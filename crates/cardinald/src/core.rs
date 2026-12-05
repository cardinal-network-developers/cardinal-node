//! What the daemon holds: the identity log and the spaces, persisted as
//! append-only logs of the objects that make them up, and kept evaluated
//! in memory.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use cardinal_crypto::{HybridKeyPair, HybridPublicKey};
use cardinal_encoding::Record;
use cardinal_identity::{EntryId, IdentityEntry, IdentityLog, IdentityState, Inserted, KeyId};
use cardinal_space::account;
use cardinal_space::entry::NodeKind;
use cardinal_space::relationship;
use cardinal_space::{Profile, SealedEntry, Space, SpaceId, SpaceOp, SpaceOpBody, ROOT};
use cardinal_sync::{identity_log_label, MemSet, SetStore};

use crate::applog::{AppendLog, Loc};
use crate::keys::Keys;
use crate::paths::Paths;

mod succession;
#[cfg(test)]
use succession::ops_hash;
pub use succession::{undo_named, LastCall, Notes, Succeeded, Undo};

/// The account-space secret holding the discovery secret.
pub const DISCOVERY_PURPOSE: &str = "discovery";

/// Largest total op size put in one entry; sealed entries may not exceed
/// 256 KiB.
pub const MAX_ENTRY_OPS_BYTES: usize = 96 * 1024;

/// Milliseconds since the Unix epoch.
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Short hex for logs.
pub fn short(id: &[u8]) -> String {
    hex::encode(&id[..id.len().min(4)])
}

/// The identity log this device belongs to.
pub struct Identity {
    /// The log.
    pub log: IdentityLog,
    /// The identity encryption keys this device can open, newest first.
    pub enc: Vec<HybridKeyPair>,
    file: AppendLog,
    locs: HashMap<EntryId, Loc>,
    /// Entry ids held (the sync set).
    pub set: MemSet,
}

impl Identity {
    /// The identity id.
    pub fn id(&self) -> EntryId {
        self.log.id()
    }

    /// The sync label of the log.
    pub fn label(&self) -> [u8; 32] {
        identity_log_label(&self.log.id())
    }

    /// The evaluated state.
    pub fn state(&self) -> Arc<IdentityState> {
        self.log.state()
    }

    fn refresh_keys(&mut self, keys: &Keys) {
        match self.log.open_encryption_key(&keys.device) {
            Ok(k) => self.enc = self.log.key_chain(k),
            Err(e) => {
                tracing::warn!("cannot open the identity encryption key yet: {e}");
            }
        }
    }

    fn key_refs(&self) -> Vec<&HybridKeyPair> {
        self.enc.iter().collect()
    }

    /// The bytes of an entry.
    pub fn get(&self, id: &EntryId) -> Option<Vec<u8>> {
        self.locs.get(id).and_then(|l| self.file.read(*l).ok())
    }

    /// Every entry's bytes, in log order.
    pub fn all_entries(&self) -> Vec<Vec<u8>> {
        self.log.entries().map(|e| e.encode()).collect()
    }

    /// Adds entries received from one of this person's devices. Returns
    /// whether the log changed.
    fn ingest(&mut self, objects: &[Vec<u8>]) -> anyhow::Result<bool> {
        let mut changed = false;
        let mut to_store: Vec<Vec<u8>> = Vec::new();
        for bytes in objects {
            let e = match IdentityEntry::decode(bytes) {
                Ok(e) => e,
                Err(err) => {
                    tracing::warn!("ignoring a malformed identity entry: {err}");
                    continue;
                }
            };
            if self.set.contains_id(&e.id()) {
                continue;
            }
            let id = e.id();
            let own = e.identity() == self.log.id();
            // Another identity's entries, held under this one's label: a
            // guardian's, up to what it did (`identity.md#distribution`).
            // They are kept only once an act shows them to be that.
            match self.log.insert_any(e) {
                Ok(Inserted::Duplicate) => continue,
                Ok(Inserted::Added(_)) => changed = true,
                Ok(Inserted::Held(_)) => {}
                Err(err) => {
                    tracing::warn!("rejected identity entry {}: {err}", short(&id));
                    continue;
                }
            }
            if own {
                self.set.insert(id);
                to_store.push(bytes.clone());
            }
            for a in self.log.take_attached() {
                changed = true;
                self.set.insert(a.id());
                to_store.push(a.encode());
            }
        }
        self.store(&to_store)?;
        Ok(changed)
    }

    fn store(&mut self, entries: &[Vec<u8>]) -> anyhow::Result<()> {
        let refs: Vec<&[u8]> = entries.iter().map(|b| b.as_slice()).collect();
        let locs = self.file.append_many(&refs)?;
        for (b, l) in entries.iter().zip(locs) {
            let e = IdentityEntry::decode(b)?;
            self.locs.insert(e.id(), l);
        }
        Ok(())
    }

    /// Appends an entry written by this device.
    pub fn record_own(&mut self, e: &IdentityEntry) -> anyhow::Result<()> {
        self.set.insert(e.id());
        self.store(&[e.encode()])
    }
}

/// Another person's identity log (`identity.md#distribution`), kept to tell
/// which of their writes count and how to reach their devices.
pub struct OtherLog {
    /// The log.
    pub log: IdentityLog,
    file: AppendLog,
    locs: HashMap<EntryId, Loc>,
    /// Entry ids held (the sync set).
    pub set: MemSet,
}

impl OtherLog {
    /// Adds entries. Returns whether the log changed.
    fn ingest(&mut self, objects: &[Vec<u8>]) -> anyhow::Result<bool> {
        let mut changed = false;
        for bytes in objects {
            let Ok(e) = IdentityEntry::decode(bytes) else {
                continue;
            };
            if self.set.contains_id(&e.id()) {
                continue;
            }
            let id = e.id();
            let own = e.identity() == self.log.id();
            match self.log.insert_any(e) {
                Ok(Inserted::Added(_)) => changed = true,
                Ok(Inserted::Held(_)) => {}
                Ok(Inserted::Duplicate) | Err(_) => continue,
            }
            if own {
                self.keep(id, bytes)?;
            }
            for a in self.log.take_attached() {
                changed = true;
                self.keep(a.id(), &a.encode())?;
            }
        }
        Ok(changed)
    }

    fn keep(&mut self, id: EntryId, bytes: &[u8]) -> anyhow::Result<()> {
        self.set.insert(id);
        for loc in self.file.append_many(&[bytes])? {
            self.locs.insert(id, loc);
        }
        Ok(())
    }

    /// The bytes of an entry.
    fn get(&self, id: &EntryId) -> Option<Vec<u8>> {
        self.locs.get(id).and_then(|l| self.file.read(*l).ok())
    }
}

/// Restoring through guardians (`hosts.md#restore`): with `root`, the
/// new root a recovery in effect named, the entries that add this
/// device as an admin device to the log collected from a host, and then
/// set a fresh encryption key whose chain carries the earlier ones
/// (`identity.md#what-a-recovery-does`). The current key comes from the
/// guardian key, rebuilt from the shares in the guardians'
/// confirmations, sealed to this device's link key.
///
/// `log` is [`Core::joining_log`]; this takes no lock, since rebuilding
/// the key may take a while.
pub fn recovered_entries(
    mut log: IdentityLog,
    keys: &Keys,
    root: &cardinal_crypto::SigningKey,
) -> anyhow::Result<Vec<(Vec<u8>, [u8; 32])>> {
    let identity = log.id();
    let identity = &identity;
    let st = log.state();
    if st.power(&root.public_key()) != Some(cardinal_identity::Power::Root) {
        anyhow::bail!(
            "the recovery is not in effect on that device yet: your guardians have not all \
             confirmed it, or their confirmations have not reached it"
        );
    }
    let recovery = log
        .recoveries()
        .into_iter()
        .find(|r| r.root == root.public_key() && st.in_effect.contains(&r.entry))
        .ok_or_else(|| anyhow::anyhow!("no recovery in that log names this device's root"))?;
    let guardian_key = log
        .rebuild_guardian_key(&recovery, &keys.device.link)
        .map_err(|e| anyhow::anyhow!("cannot rebuild the guardian key from the shares: {e}"))?;
    let enc = log.open_with_guardian_key(&guardian_key, &recovery.policy)?;
    let current = log
        .key_chain(enc)
        .into_iter()
        .next()
        .expect("the key itself");
    let request = keys
        .device
        .request(identity, cardinal_identity::Power::Admin);
    let added = log.add_key(root, &request, Some(&current))?;
    let fresh = HybridKeyPair::generate();
    let rotated = log.set_encryption_key(root, &fresh, Some(&current))?;
    Ok(vec![
        (added.encode(), added.id()),
        (rotated.encode(), rotated.id()),
    ])
}

/// Sealed entries written, by space.
pub type Written = Vec<(SpaceId, Vec<u8>)>;

/// Every entry of a log, its own first in log order, then those of the
/// logs held under its label: what an identity log file holds.
pub fn log_bytes(log: &IdentityLog) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = log.entries().map(|e| e.encode()).collect();
    for a in log.attached() {
        out.extend(a.entries().map(|e| e.encode()));
    }
    out
}

/// Helpers on [`MemSet`].
pub trait SetExt {
    /// Whether the set holds `id`.
    fn contains_id(&self, id: &[u8; 32]) -> bool;
}

impl SetExt for MemSet {
    fn contains_id(&self, id: &[u8; 32]) -> bool {
        cardinal_sync::SetStore::contains(self, id)
    }
}

/// What this device held when an epoch reached it, which is when it first
/// held the epoch's key: each member's encryption key, and whom it knew to
/// be frozen (`spaces.md#when-to-rotate`). Nothing in a space says whom an
/// epoch was wrapped for, or with which of a member's keys, so a device
/// keeps its own account with each epoch, as it keeps the space, and
/// compares. Who had left is not in it: the rule read from the entries
/// covers every `leave` the epoch was started without, whenever it arrives.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct Reached {
    /// The fingerprint of each member's encryption key, by identity.
    keys: BTreeMap<String, String>,
    /// Whom this device knew to be frozen.
    frozen: BTreeSet<String>,
}

impl Reached {
    /// What this device holds now of the members of a space who have not
    /// left: the others are given no epoch, whatever becomes of their keys.
    fn now(space: &Space, logs: &[Arc<IdentityState>]) -> Reached {
        let mut now = Reached::default();
        for who in space.present() {
            let Some(st) = logs.iter().find(|st| st.identity == who) else {
                continue;
            };
            if let Some(k) = &st.encryption_key {
                let key = hex::encode(k.public.fingerprint());
                now.keys.insert(hex::encode(who), key);
            }
            if st.frozen {
                now.frozen.insert(hex::encode(who));
            }
        }
        now
    }

    /// Whether a new epoch is due for what changed since: the encryption
    /// key of a member who would be given the next one, or a member this
    /// device has learned is frozen.
    fn calls_for_a_new_epoch(&self, now: &Reached) -> bool {
        let key = |(who, key): (&String, &String)| {
            !now.frozen.contains(who) && self.keys.get(who).is_some_and(|was| was != key)
        };
        now.keys.iter().any(key) || now.frozen.iter().any(|who| !self.frozen.contains(who))
    }
}

/// Whom this device has told its person of, among those added to a space
/// (`hosts.md#telling-others-where-to-reach-you`, "A yes is to the
/// space"). It is this device's own note, kept beside the space and not in
/// it, and no other device sees it. Each addition is noted once: as one
/// there is nothing to say of, or as one the person is still to be told
/// of. It is not worked out from when the list was last set: the list is
/// set again whenever an address or a token changes.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct Arrivals {
    /// The additions the person has been told of, or need not be: the
    /// `add_member` entries, in hex.
    told: BTreeSet<String>,
    /// The additions they are still to be told of, and whom each added.
    due: BTreeMap<String, String>,
}

/// A yes this device keeps to itself (`hosts.md`, "An act that cannot be
/// finished is finished later, by the same device"): its person joined
/// among contacts, or said their hosts may be named, while no host could
/// be reached to register a token. It is kept beside the space, not in it
/// or in the account, and no other device sees it. It holds the entries
/// that had set the list when it was kept: once the list is set by
/// anything else, on any device, to anything, that is later than the yes,
/// and the yes is given up.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct KeptYes {
    /// The entries whose lists the reach node held, in hex, sorted.
    list_set_by: Vec<String>,
    /// The additions that counted when it was kept, in hex: who the yes
    /// was said among. Whoever is added before it is finished came after
    /// it, though the entry that names the hosts will have their addition
    /// in its past (R6). `None` in a note an earlier version kept, which
    /// is finished as that version would have.
    #[serde(default)]
    present: Option<BTreeSet<String>>,
}

/// What this person's reach node in a space tells, and whom
/// (`hosts.md#telling-others-where-to-reach-you`). A reach node says where
/// a person's hosts are to every member, and for a host at home that is a
/// home address. Their contacts have a host of theirs already; anyone else
/// in the space learns it there.
///
/// The list is the person's answer, and nothing else records one: an empty
/// list is their no, or their having no host, and no device can tell which.
/// So what software may do to the list is two things kept apart. On its
/// own a device changes only the entry that names itself (D70): a host
/// keeps its own endpoints and token current and takes itself out when it
/// stops serving, and no device judges, changes or removes another's, or
/// writes only to make two lists one. It names a host where none is named
/// only when its person says so on this device, or joins among contacts,
/// or in a relationship, where a device that becomes a host adds itself.
/// Everything here is read off what
/// the list holds now, whether there is a host, whether the space is
/// joined and is a relationship, and who is not a contact. Who was added
/// while the hosts were named, and is still to be told of, changes none of
/// it: a yes is to the space as it grows, and nothing waits for the
/// person.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Telling {
    /// Whether their reach node there names a host now. Where two of their
    /// devices set it at the same moment and either set it empty, it names
    /// none.
    pub shared: bool,
    /// Whether it has ever been set, if only to an empty list.
    pub set: bool,
    /// Whether it holds two lists or more, set by their devices at the
    /// same moment. Both count, and nobody writes only to make them one:
    /// they become one when a device next writes its own entry, or the
    /// person says yes or no.
    pub two: bool,
    /// Whether this device keeps a yes of theirs that it could not finish:
    /// it names their hosts once one can be reached, unless the list is
    /// set meanwhile.
    pub waiting: bool,
    /// Whether they have a host to name.
    pub hosted: bool,
    /// How many of their hosts the list does not name.
    pub unnamed: usize,
    /// Whether this device is one of them: a host of theirs, by its own
    /// account, that the list does not name.
    pub own_unnamed: bool,
    /// Whether this device is a host of theirs because it named itself,
    /// having an address outside (D72), and not by the person's act.
    pub own_self_named: bool,
    /// Whether every other member is a trusted contact, none refused:
    /// where a device that named itself names itself unasked (D72).
    pub trusted_only: bool,
    /// Whether the person's account records "no hosts here" for the space
    /// (D75): no host names itself there.
    pub said_no: bool,
    /// Whether it records "not this host here" for this device (D75).
    pub own_not_here: bool,
    /// The hosts it records "not this host here" for, by static key.
    pub not_here: Vec<[u8; 32]>,
    /// Whether they are in the space by their own doing.
    pub joined: bool,
    /// Whether they have left it.
    pub left: bool,
    /// Whether the space is the relationship with a contact, whose devices
    /// have a host of the person's from it already: there the list is kept
    /// at the person's hosts, a new one included.
    pub relationship: bool,
    /// The members who are not their contacts and have not left: who
    /// learns what the reach node says and had no host of theirs already.
    pub who: Vec<[u8; 32]>,
    /// Those of them who were added while the list named the person's
    /// hosts, and of whom this device has not yet told its person.
    pub late: Vec<[u8; 32]>,
    /// The addresses of their hosts: what is learned.
    pub what: Vec<String>,
}

impl Telling {
    /// Whether everyone else there has a host of the person's already:
    /// they are all contacts.
    fn among_contacts(&self) -> bool {
        self.who.is_empty()
    }

    /// Whether the person must be asked before software names their hosts
    /// there: they have a host, someone there is not their contact, and
    /// they have given no answer, which is a list they set. An offer always
    /// asks: whoever left emptied the list in leaving. Once they are in
    /// the space with a list set, empty or not, that is their answer, and
    /// only they change it.
    pub fn ask(&self) -> bool {
        let learns = !self.who.is_empty();
        self.hosted && learns && (!self.joined || !self.set)
    }

    /// Whether joining names the person's hosts: as they say now, or,
    /// where they say nothing, only among contacts.
    pub fn joins_sharing(&self, reach: Option<bool>) -> bool {
        reach.unwrap_or(self.among_contacts())
    }

    /// Those who are not the person's contacts and were added to a space
    /// where their reach node already named their hosts, of whom this
    /// device has yet to tell them: it SHOULD, and offer to empty the
    /// list. Nothing waits for that.
    pub fn added(&self) -> &[[u8; 32]] {
        match self.shared && self.joined {
            true => &self.late,
            false => &[],
        }
    }

    /// Whether software sets the list now without asking, to more than it
    /// names (D75, `hosts.md#telling-others-where-to-reach-you`). Only
    /// among contacts, and never where the person's account says "no
    /// hosts here". Where the list was never set, the person is in the
    /// space, as whoever made it is, and this is their joining: every host
    /// of theirs that may be named unasked is. Where it is set, empty or
    /// not, a host names itself, and no device adds another: this device,
    /// where the list does not name it and the account does not say "not
    /// this host here" for it. A list emptied by mistake fills itself
    /// again that way.
    ///
    /// A device that named itself (D72) names itself unasked only where
    /// every other member is a trusted contact.
    pub fn sets_unasked(&self) -> bool {
        if !self.joined || !self.among_contacts() || self.said_no {
            return false;
        }
        if !self.set {
            return true;
        }
        if !self.own_unnamed || self.own_not_here {
            return false;
        }
        !self.own_self_named || self.trusted_only
    }

    /// Whether what software would set unasked is worth an entry, given
    /// how many hosts it could add: one or more. A device writes the list
    /// when it has something to say (D75): with none to add it leaves the
    /// list as it is, unset too, and a device that cannot reach its
    /// person's host now waits for the host.
    pub fn worth_saying(&self, hosts: usize) -> bool {
        hosts > 0
    }

    /// Whether software empties the reach node now: the person has left
    /// and it names a host all the same. Emptying it again is the one
    /// thing a member who has left still writes
    /// (`spaces.md#members-and-roles`). Setting an empty list tells nobody
    /// anything, and needs no asking.
    pub fn empties_unasked(&self) -> bool {
        self.shared && self.left
    }

    /// Whether a host keeps its own entry in the list current: a token
    /// that has gone, an address that changed, and taking itself out when
    /// it stops serving. That needs no asking: the person agreed to the
    /// space naming their hosts, whoever is added to it.
    pub fn keeps_current(&self) -> bool {
        self.shared && self.joined
    }
}

/// Whether `who` is given sets of this person's to hold
/// ([`Core::held_given`]): every node this person has for them names them
/// a guardian, or is a recovery's relationship, and none refuses them.
/// Two nodes for one contact, made at once on two devices, are one
/// contact (`presence.rs`).
pub fn holds_for(contacts: &[account::ContactRecord], who: &[u8; 32]) -> bool {
    let nodes = account::nodes_of(contacts, who);
    let says = |c: &&account::ContactRecord| (c.guardian || c.recovery_of.is_some()) && !c.refused;
    !nodes.is_empty() && nodes.iter().all(says)
}

/// How long a device remembers passing a group's messages between two
/// other members (D89): thirty days. A family's or a club's group can be
/// quiet for weeks, and a month still holds the last time two of its people
/// spoke through this device; what is older says little about whether they
/// need it now, and goes, so the record stays small and soon forgets
/// people who have since found their own way to each other.
pub const RELAYED_FOR_MS: u64 = 30 * 24 * 3600 * 1000;

/// How often passing on between one pair is noted again: once an hour.
const RELAY_NOTED_EVERY_MS: u64 = 3600 * 1000;

/// [`Core::is_joined`], from the account and the space.
pub fn joined_in(account: Option<&Space>, sp: &Space, space: &SpaceId, me: &[u8; 32]) -> bool {
    if sp.accepted_by(me) {
        return true;
    }
    if sp.has_left(me) || sp.role_of(me).is_none() {
        return false;
    }
    account.is_some_and(|a| {
        account::spaces(a.state())
            .iter()
            .any(|r| r.space == *space && !r.declined)
    })
}

/// The entries whose lists a person's reach node holds, in hex, sorted:
/// what a [`KeptYes`] is kept against.
fn list_set_by(space: &Space, who: &[u8; 32]) -> Vec<String> {
    let values = space.state().reach_values(who, 1).iter();
    let mut by: Vec<String> = values.map(|v| hex::encode(v.entry)).collect();
    by.sort();
    by.dedup();
    by
}

/// One space as this device holds it.
pub struct Holder {
    /// The space id (also its sync label).
    pub id: SpaceId,
    /// The opened space, once its genesis entry has been opened.
    pub space: Option<Space>,
    /// Sealed ids held (the sync set).
    pub set: MemSet,
    locs: HashMap<[u8; 32], Loc>,
    /// Sealed entries that could not be opened yet (no epoch key).
    pending: Vec<SealedEntry>,
    file: AppendLog,
    /// Something was taken into the space in memory and could not be
    /// saved: what is in memory is no longer what the device holds, and
    /// is read again from what it does ([`Core::settle`]).
    unsaved: bool,
    /// Bumped whenever the state may have changed.
    pub version: u64,
    /// The encryption keys of the other members, for a new epoch.
    member_keys: Vec<HybridPublicKey>,
    /// The next write must start a new epoch because of who is in the
    /// space (`spaces.md#when-to-rotate`): by this device's record of the
    /// current epoch, or by the entries, or because the epoch was begun by
    /// a member this device would leave out.
    leave_out: bool,
    /// By epoch id: what this device held when the epoch reached it.
    reached: BTreeMap<String, Reached>,
    reached_at: PathBuf,
    /// Whom this device has told its person of, among those added.
    arrivals: Arrivals,
    arrivals_at: PathBuf,
    /// A yes of the person's that this device has yet to finish.
    kept_yes: Option<KeptYes>,
    kept_yes_at: PathBuf,
    /// Sealed geneses of successors, held in this space's set
    /// (`spaces.md#following`, the trail), as this device's keys opened
    /// them.
    foreign: Vec<SealedEntry>,
    /// Their sealed ids, to tell one held already by looking it up.
    foreign_ids: std::collections::HashSet<[u8; 32]>,
    /// The space each one is the genesis of, by sealed id, once opened
    /// here (`None`: no key here opens it).
    pub(crate) foreign_opened: HashMap<[u8; 32], Option<SpaceId>>,
    /// What following was last judged on here, while nothing it rests on
    /// has changed: the verdict noted stands.
    pub(crate) follow_checked: Option<[u8; 32]>,
    /// How many entries of this device's work this space did not carry,
    /// which its person may send again here, and how many their role here
    /// no longer lets them send (D106): as last counted.
    pub(crate) uncarried: (usize, usize),
    /// Where the initial state of a successor is kept, as its canonical
    /// state, once it was checked or written here.
    initial_at: PathBuf,
    /// What this device noted of following and posting again here.
    notes: Notes,
    notes_at: PathBuf,
    /// How many times the notes were changed here, and the newest change
    /// written to disk: a write made outside the core's lock ([`NotesSave`])
    /// never puts an older copy over a newer one.
    notes_gen: u64,
    notes_written: Arc<std::sync::Mutex<u64>>,
    /// The entries of the space this one succeeds that its initial state
    /// carried, worked out when first asked.
    carried: Option<std::collections::HashSet<EntryId>>,
    /// The initial state this successor waits for while it is not here:
    /// its profile, the space it succeeds, and the blob reference.
    wants_initial: Option<(Profile, Option<SpaceId>, Record)>,
    /// Where a light holder keeps what it holds of the history before its
    /// checkpoint (`state.md#light-holders`): [`cardinal_space::LightParts`].
    light_at: PathBuf,
    /// A light holder is fetching the whole history back: what it holds
    /// by id only is out of its set until then, so that reconciling
    /// fetches it.
    pub(crate) fetching: bool,
}

/// A space's notes, to be written to disk where nothing waits on it, as
/// outside the core's lock: a copy older than one written already is not
/// written.
pub struct NotesSave {
    space: SpaceId,
    at: PathBuf,
    bytes: Result<Vec<u8>, String>,
    gen: u64,
    written: Arc<std::sync::Mutex<u64>>,
}

impl NotesSave {
    /// Writes the notes, unless newer ones were written already.
    pub fn write(self) {
        let mut written = self.written.lock().unwrap_or_else(|e| e.into_inner());
        if *written >= self.gen {
            return;
        }
        let saved = self
            .bytes
            .map_err(std::io::Error::other)
            .and_then(|bytes| crate::paths::write_private(&self.at, &bytes, 0o600));
        match saved {
            Ok(()) => *written = self.gen,
            Err(e) => tracing::warn!("space {}: keeping its notes: {e}", short(&self.space)),
        }
    }

    /// Writes the notes on a thread for blocking work, where there is a
    /// runtime to give one, and else at once.
    pub fn write_later(self) {
        match tokio::runtime::Handle::try_current() {
            Ok(rt) => {
                rt.spawn_blocking(move || self.write());
            }
            Err(_) => self.write(),
        }
    }
}

/// What ingesting objects did.
#[derive(Debug, Default)]
pub struct Ingested {
    /// Objects new to this device.
    pub new: usize,
    /// Some entries wait for parents this device lacks.
    pub missing_parents: bool,
    /// How many objects, new or waiting until now, have all they need
    /// here: what this device can announce.
    pub complete: usize,
    /// Those of them it can pass on as they are. Fewer than `complete` when
    /// there were many, or some had been waiting: a notice then names the
    /// heads.
    pub objects: Vec<Vec<u8>>,
}

impl Holder {
    fn dir(paths: &Paths, id: &SpaceId) -> PathBuf {
        paths.spaces().join(hex::encode(id))
    }

    /// Opens (or creates) the holder's storage and judges what it holds,
    /// with the identity logs this device has.
    fn open(
        paths: &Paths,
        id: SpaceId,
        keys: &[&HybridKeyPair],
        logs: &[Arc<IdentityState>],
    ) -> anyhow::Result<Holder> {
        let (file, records) = AppendLog::open(&Self::dir(paths, &id).join("entries.log"))?;
        let mut h = Holder {
            id,
            space: None,
            set: MemSet::new(),
            locs: HashMap::new(),
            pending: Vec::new(),
            file,
            unsaved: false,
            version: 0,
            member_keys: Vec::new(),
            leave_out: false,
            reached: BTreeMap::new(),
            reached_at: Self::dir(paths, &id).join("epochs.json"),
            arrivals: Arrivals::default(),
            arrivals_at: Self::dir(paths, &id).join("arrivals.json"),
            kept_yes: None,
            kept_yes_at: Self::dir(paths, &id).join("kept-yes.json"),
            foreign: Vec::new(),
            foreign_ids: Default::default(),
            foreign_opened: HashMap::new(),
            follow_checked: None,
            uncarried: (0, 0),
            initial_at: Self::dir(paths, &id).join("initial-state.bin"),
            notes: Notes::default(),
            notes_at: Self::dir(paths, &id).join("succession.json"),
            notes_gen: 0,
            notes_written: Arc::new(std::sync::Mutex::new(0)),
            carried: None,
            wants_initial: None,
            light_at: Self::dir(paths, &id).join("light.bin"),
            fetching: false,
        };
        if let Ok(bytes) = std::fs::read(&h.notes_at) {
            h.notes = serde_json::from_slice(&bytes).unwrap_or_default();
        }
        h.kept_yes = std::fs::read(&h.kept_yes_at)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok());
        // No note, or one that cannot be read, is nobody told of yet.
        if let Ok(bytes) = std::fs::read(&h.arrivals_at) {
            h.arrivals = serde_json::from_slice(&bytes).unwrap_or_default();
        }
        // No record, or one that cannot be read, is an epoch that reaches
        // this device now.
        if let Ok(bytes) = std::fs::read(&h.reached_at) {
            h.reached = serde_json::from_slice(&bytes).unwrap_or_default();
        }
        let mut sealed = Vec::new();
        for (loc, bytes) in records {
            let sid = *blake3::hash(&bytes).as_bytes();
            h.locs.insert(sid, loc);
            h.set.insert(sid);
            match SealedEntry::decode(&bytes) {
                Ok(s) => sealed.push(s),
                Err(e) => tracing::warn!("space {}: bad stored entry: {e}", short(&id)),
            }
        }
        // A light holder holds the history before its checkpoint by id.
        if let Some(parts) = h.light_from_disk() {
            for sid in &parts.by_id {
                h.set.insert(*sid);
            }
        }
        h.rebuild(sealed, keys, logs);
        Ok(h)
    }

    /// What this device kept as a light holder, if it is one.
    fn light_from_disk(&self) -> Option<cardinal_space::LightParts> {
        let bytes = std::fs::read(&self.light_at).ok()?;
        match cardinal_space::LightParts::decode(&bytes, self.id) {
            Ok(p) => Some(p),
            Err(e) => {
                tracing::warn!(
                    "space {}: what it kept as a light holder: {e}",
                    short(&self.id)
                );
                None
            }
        }
    }

    /// Starts again from nothing with `extra` added: opens the genesis, adds
    /// everything with no identity log at hand, so that nothing counts yet
    /// and no state is built, then judges it all once with the logs.
    fn rebuild(
        &mut self,
        extra: Vec<SealedEntry>,
        keys: &[&HybridKeyPair],
        logs: &[Arc<IdentityState>],
    ) {
        let mut all: Vec<SealedEntry> = std::mem::take(&mut self.pending);
        all.extend(std::mem::take(&mut self.foreign));
        self.foreign_ids.clear();
        // A light holder's skeletons go with it (`state.md#light-holders`).
        let mut light = match &self.space {
            Some(sp) => sp.light_parts(),
            None => self.light_from_disk(),
        };
        if let Some(sp) = self.space.take() {
            all.extend(sp.sealed_entries().map(|(_, s)| s.clone()));
        }
        all.extend(extra);
        let mut space = None;
        for s in all.iter().filter(|s| s.wraps().is_some()) {
            if let Ok(sp) = Space::open_genesis(s, keys, None) {
                if sp.id() == self.id {
                    space = Some(sp);
                    break;
                }
            }
        }
        if space.is_none() {
            space = Self::open_added(self.id, &all, keys);
        }
        let Some(mut space) = space else {
            self.pending = all;
            return;
        };
        // A successor starts from its initial state, checked against the
        // space it succeeds or written here: until it is, nothing of it
        // is opened (`spaces.md#following`).
        // One whose genesis gives no initial state starts from an empty one.
        if let Some(from) = space.succession().filter(|f| f.initial_state.is_some()) {
            match self.initial(space.profile()) {
                Some(st) => space.set_initial_state(st),
                None => {
                    let r = from.initial_state.clone();
                    let wants = r.map(|r| (space.profile(), from.succeeds, r));
                    self.wants_initial = wants;
                    self.pending = all;
                    return;
                }
            }
        }
        self.wants_initial = None;
        let mut rest = all;
        loop {
            let mut progress = false;
            let mut still = Vec::new();
            for s in rest {
                match space.receive(s.clone(), keys) {
                    Ok(_) => progress = true,
                    Err(cardinal_space::Error::NoEpochKey) => still.push(s),
                    Err(cardinal_space::Error::WrongSpace) => self.keep_foreign(s),
                    Err(e) => tracing::debug!("space {}: entry not opened: {e}", short(&self.id)),
                }
            }
            rest = still;
            if !progress || rest.is_empty() {
                break;
            }
        }
        self.pending = rest;
        if let Some(parts) = light.take() {
            let by_id = parts.by_id.clone();
            if let Err(e) = space.restore_light(parts) {
                // What it kept does not fit what it holds: it fetches the
                // history it held by id, as a device that never had it,
                // and starts again from what it holds whole.
                tracing::warn!(
                    "space {}: cannot start from its checkpoint again: {e}",
                    short(&self.id)
                );
                for sid in &by_id {
                    if !self.locs.contains_key(sid) {
                        self.set.remove(sid);
                    }
                }
                self.fetching = false;
                let _ = std::fs::remove_file(&self.light_at);
                self.space = Some(space);
                return self.rebuild(Vec::new(), keys, logs);
            }
        }
        space.set_identities(logs.iter().cloned());
        space.check_light();
        self.space = Some(space);
        self.whole_again();
        self.version += 1;
    }

    // ---------------------------------------------------- light holders

    /// What this device is as a light holder of the space, if it is one.
    pub fn light(&self) -> Option<cardinal_space::LightStatus> {
        self.space.as_ref()?.light()
    }

    /// Makes this device a light holder of the space
    /// (`state.md#light-holders`): it writes a checkpoint of the state at
    /// its valid heads, where its person may write here, and starts from
    /// it, keeping of the history before it what [`Space::go_light`]
    /// keeps. A light holder starts again from a new checkpoint the same
    /// way. Returns the sealed entries written, to send to the person's
    /// other devices and the space's holders.
    pub fn go_light(&mut self, identity: &Identity, keys: &Keys) -> anyhow::Result<Vec<Vec<u8>>> {
        let Some(sp) = self.space.as_ref() else {
            anyhow::bail!("the space is not open here yet");
        };
        if sp.light().is_some_and(|l| l.stale.is_some()) || self.fetching {
            anyhow::bail!("the space is fetching its whole history first");
        }
        let me = identity.id();
        let writes = sp
            .role_of(&me)
            .is_some_and(|r| r >= cardinal_space::entry::WRITER)
            && sp.accepted_by(&me)
            && !sp.has_left(&me)
            && !sp.ended();
        let mut written = Vec::new();
        let (frontier, checkpoint) = if writes {
            may_sign(identity, keys)?;
            // a new epoch that is due starts before the checkpoint
            if let Some(b) = self.rotate_if_due(identity, keys)? {
                written.push(b);
            }
            let sp = self.space.as_mut().expect("open");
            let (id, sealed, _) =
                sp.write_checkpoint(&identity.log, &keys.device.signing, Some(now_ms()))?;
            let bytes = sealed.encode();
            self.persist(&[(sealed.sealed_id(), bytes.clone())])?;
            written.push(bytes);
            let sp = self.space.as_ref().expect("open");
            let (frontier, _) = sp.checkpoint_in(&id).expect("just written");
            (frontier, Some(id))
        } else {
            // One whose person may not write here keeps a checkpoint of
            // its own, written nowhere (DEVIATIONS: a reader cannot write
            // op 37).
            (sp.heads(), None)
        };
        let sp = self.space.as_mut().expect("open");
        sp.go_light(&frontier, checkpoint)?;
        self.save_light()?;
        self.version += 1;
        Ok(written)
    }

    /// Starts fetching the whole history back: what is held by id only
    /// leaves the set, so that reconciling with any holder fetches it. For
    /// a light holder whose state may no longer be the space's, or one
    /// that is to be full again.
    pub fn fetch_whole(&mut self) {
        let Some(sp) = self.space.as_ref() else {
            return;
        };
        if self.fetching || sp.light().is_none() {
            return;
        }
        for sid in sp.held_by_id() {
            self.set.remove(&sid);
        }
        self.fetching = true;
        tracing::info!(
            "space {}: fetching its whole history ({:?})",
            short(&self.id),
            sp.light().and_then(|l| l.stale)
        );
        self.version += 1;
        // nothing to fetch: everything before the checkpoint is here whole
        self.whole_again();
    }

    /// Goes back to being a full holder once the whole history is here
    /// again. Returns whether it did.
    fn whole_again(&mut self) -> bool {
        let Some(sp) = self.space.as_mut() else {
            return false;
        };
        if !sp.whole_again() {
            return false;
        }
        if let Err(e) = sp.go_full() {
            tracing::warn!("space {}: {e}", short(&self.id));
            return false;
        }
        self.fetching = false;
        let _ = std::fs::remove_file(&self.light_at);
        tracing::info!("space {}: the whole history is here again", short(&self.id));
        self.version += 1;
        true
    }

    /// Keeps what a light holder holds: its file, written whole first, and
    /// then the log of sealed entries, written again with only what is
    /// held whole. A crash between the two leaves the whole history in the
    /// log, which the next start finds and goes on from.
    fn save_light(&mut self) -> anyhow::Result<()> {
        let Some(sp) = self.space.as_ref() else {
            return Ok(());
        };
        let Some(parts) = sp.light_parts() else {
            let _ = std::fs::remove_file(&self.light_at);
            return Ok(());
        };
        crate::paths::write_private(&self.light_at, &parts.encode(), 0o600)?;
        let mut keep: Vec<Vec<u8>> = sp.sealed_entries().map(|(_, s)| s.encode()).collect();
        keep.extend(self.pending.iter().map(SealedEntry::encode));
        keep.extend(self.foreign.iter().map(SealedEntry::encode));
        let path = Self::dir_of(&self.light_at).join("entries.log");
        let mut buf = Vec::new();
        for b in &keep {
            buf.extend_from_slice(&(b.len() as u32).to_le_bytes());
            buf.extend_from_slice(b);
        }
        crate::paths::write_private(&path, &buf, 0o600)?;
        let (file, records) = AppendLog::open(&path)?;
        self.file = file;
        self.locs.clear();
        self.set = MemSet::new();
        for (loc, bytes) in records {
            let sid = *blake3::hash(&bytes).as_bytes();
            self.locs.insert(sid, loc);
            self.set.insert(sid);
        }
        for sid in &parts.by_id {
            self.set.insert(*sid);
        }
        Ok(())
    }

    fn dir_of(file: &Path) -> PathBuf {
        file.parent().map(Path::to_path_buf).unwrap_or_default()
    }

    /// Bytes this space takes on this device: the log of sealed entries,
    /// and a light holder's file.
    pub fn bytes_here(&self) -> u64 {
        let size = |p: &Path| std::fs::metadata(p).map_or(0, |m| m.len());
        size(&Self::dir_of(&self.light_at).join("entries.log")) + size(&self.light_at)
    }

    /// A space this identity was added to after it began: the key comes in
    /// the entry that added them, and the earlier ones in rotations.
    fn open_added(id: SpaceId, all: &[SealedEntry], keys: &[&HybridKeyPair]) -> Option<Space> {
        let ring = Space::keys_in(all, keys);
        if ring.is_empty() {
            return None;
        }
        all.iter().find_map(|s| {
            let key = ring.get(&s.epoch())?;
            let e = s.open_with(key).ok()?;
            if !e.is_genesis() || e.id() != id {
                return None;
            }
            Space::open_genesis_with(s, ring.clone(), None).ok()
        })
    }

    /// Keeps a sealed entry of another space that came in this one's set:
    /// a successor's genesis, which the trail gives with the old space's
    /// set. Anything else of another space is no part of this one.
    fn keep_foreign(&mut self, s: SealedEntry) {
        keep_foreign_in(&mut self.foreign, &mut self.foreign_ids, s);
    }

    /// The initial state kept here, if this is a successor whose initial
    /// state was checked or written on this device.
    fn initial(&self, profile: Profile) -> Option<cardinal_space::State> {
        let bytes = std::fs::read(&self.initial_at).ok()?;
        let r = Record::decode(&bytes).ok()?;
        cardinal_space::State::from_canonical(profile, &r).ok()
    }

    /// The sealed geneses of successors held in this space's set.
    pub fn foreign(&self) -> &[SealedEntry] {
        &self.foreign
    }

    /// What this device noted of following and posting again here.
    pub fn notes(&self) -> &Notes {
        &self.notes
    }

    fn save_notes(&mut self) {
        self.notes_to_save().write();
    }

    /// The notes as they are now, to be written: by [`NotesSave::write`],
    /// which may run once the core's lock is let go.
    fn notes_to_save(&mut self) -> NotesSave {
        self.version += 1;
        self.notes_gen += 1;
        NotesSave {
            space: self.id,
            at: self.notes_at.clone(),
            bytes: serde_json::to_vec(&self.notes).map_err(|e| e.to_string()),
            gen: self.notes_gen,
            written: self.notes_written.clone(),
        }
    }

    /// How many objects the set holds.
    pub fn set_len(&self) -> usize {
        cardinal_sync::SetStore::len(&self.set)
    }

    /// The profile, once open.
    pub fn profile(&self) -> Option<Profile> {
        self.space.as_ref().map(|s| s.profile())
    }

    /// Sealed entries held that could not be opened yet, for want of an
    /// epoch key.
    pub fn pending(&self) -> &[SealedEntry] {
        &self.pending
    }

    /// The bytes of a sealed entry.
    pub fn get(&self, sid: &[u8; 32]) -> Option<Vec<u8>> {
        self.locs.get(sid).and_then(|l| self.file.read(*l).ok())
    }

    /// Sealed ids of the heads of everything held, valid here or not: what
    /// a `heads` notice names, for a peer to fetch what it lacks.
    pub fn head_ids(&self) -> Vec<[u8; 32]> {
        let Some(sp) = &self.space else {
            return Vec::new();
        };
        sp.dag()
            .heads()
            .iter()
            .filter_map(|h| sp.sealed(h).map(|s| s.sealed_id()))
            .collect()
    }

    fn persist(&mut self, items: &[([u8; 32], Vec<u8>)]) -> anyhow::Result<()> {
        let refs: Vec<&[u8]> = items.iter().map(|(_, b)| b.as_slice()).collect();
        let locs = match self.file.append_many(&refs) {
            Ok(locs) => locs,
            Err(e) => {
                // Whatever of this is in the space in memory already must
                // not stay: later entries would name it as a parent.
                self.unsaved = true;
                return Err(e.into());
            }
        };
        for ((sid, _), l) in items.iter().zip(locs) {
            self.locs.insert(*sid, l);
            self.set.insert(*sid);
        }
        Ok(())
    }

    /// Adds sealed entries received from another device.
    fn ingest(
        &mut self,
        objects: &[Vec<u8>],
        keys: &[&HybridKeyPair],
        logs: &[Arc<IdentityState>],
    ) -> anyhow::Result<Ingested> {
        let mut fresh = Vec::new();
        let mut items = Vec::new();
        for bytes in objects {
            let sid = *blake3::hash(bytes).as_bytes();
            if self.set.contains_id(&sid) || items.iter().any(|(s, _)| *s == sid) {
                continue;
            }
            match SealedEntry::decode(bytes) {
                Ok(s) => {
                    fresh.push(s);
                    items.push((sid, bytes.clone()));
                }
                Err(e) => tracing::warn!("space {}: ignoring a bad object: {e}", short(&self.id)),
            }
        }
        let mut out = Ingested {
            new: fresh.len(),
            ..Ingested::default()
        };
        if fresh.is_empty() {
            out.missing_parents = self.is_waiting();
            return Ok(out);
        }
        self.persist(&items)?;
        if self.space.is_none() || fresh.len() > 16 {
            out.complete = fresh.len();
            self.rebuild(fresh, keys, logs);
        } else if let Some(space) = self.space.as_mut() {
            for (s, (_, bytes)) in fresh.into_iter().zip(items) {
                match space.receive(s.clone(), keys) {
                    Ok(Inserted::Added(released)) => {
                        out.complete += released.len();
                        out.objects.push(bytes);
                    }
                    Ok(_) => {}
                    Err(cardinal_space::Error::NoEpochKey) => self.pending.push(s),
                    Err(cardinal_space::Error::WrongSpace) => {
                        keep_foreign_in(&mut self.foreign, &mut self.foreign_ids, s)
                    }
                    Err(e) => tracing::warn!("space {}: entry rejected: {e}", short(&self.id)),
                }
            }
            out.complete += self.open_pending(keys);
            self.version += 1;
        }
        // A light holder that fetched back the whole history is full again;
        // one whose state may no longer be the space's fetches it.
        let started = if self.fetching {
            self.whole_again();
            false
        } else if self.light().is_some_and(|l| l.stale.is_some()) {
            self.fetch_whole();
            true
        } else {
            false
        };
        // fetching starts by reconciling with the sender again
        out.missing_parents = self.is_waiting() || started;
        Ok(out)
    }

    /// Tries again the entries no key could open yet. Returns how many
    /// entries that completed.
    fn open_pending(&mut self, keys: &[&HybridKeyPair]) -> usize {
        let Some(space) = self.space.as_mut() else {
            return 0;
        };
        let mut complete = 0;
        for s in std::mem::take(&mut self.pending) {
            match space.receive(s.clone(), keys) {
                Ok(Inserted::Added(released)) => complete += released.len(),
                Ok(_) => {}
                Err(cardinal_space::Error::NoEpochKey) => self.pending.push(s),
                Err(cardinal_space::Error::WrongSpace) => {
                    keep_foreign_in(&mut self.foreign, &mut self.foreign_ids, s)
                }
                Err(_) => {}
            }
        }
        complete
    }

    /// Whether entries wait for parents this device lacks. A genesis is too
    /// long to push, so what follows it can be the first to arrive.
    fn is_waiting(&self) -> bool {
        match &self.space {
            Some(sp) => sp.dag().held().next().is_some(),
            None => self.set.len() > 0,
        }
    }

    /// Whether the next write must start a new epoch
    /// (`spaces.md#when-to-rotate`): since the current one reached this
    /// device a member's encryption key changed, a member left, or the
    /// device learned that one is frozen ([`Reached`]); or the entries say
    /// so, on every device alike; or the epoch was begun by a member this
    /// device would leave out; or it is not wrapped for this identity's own
    /// key, which a removal always changes. A device that cannot open the
    /// current key yet cannot tell, and waits. Only a writer starts an
    /// epoch.
    fn rotation_due(&self, identity: &Identity) -> bool {
        let Some(space) = &self.space else {
            return false;
        };
        let writer = cardinal_space::entry::WRITER;
        let me = identity.id();
        if space.role_of(&me).is_none_or(|r| r < writer) || space.has_left(&me) {
            return false;
        }
        // Nothing is written in a space that has ended but what witnesses
        // or keeps, and that starts no epoch.
        if space.ended() {
            return false;
        }
        if self.leave_out {
            return true;
        }
        let st = identity.log.state();
        match (identity.enc.first(), &st.encryption_key) {
            (Some(k), Some(current)) if *k.public_key() == current.public => {
                !space.epoch_wrapped_for(k)
            }
            _ => false,
        }
    }

    /// Writes on every head if `key` wrote something nothing else builds
    /// on, so that it stays when the key is removed. Returns the sealed
    /// bytes to send to the person's other devices.
    pub fn witness(
        &mut self,
        identity: &Identity,
        keys: &Keys,
        key: &KeyId,
    ) -> anyhow::Result<Option<Vec<u8>>> {
        if !self.space.as_ref().is_some_and(|s| s.has_unwitnessed(key)) {
            return Ok(None);
        }
        Ok(Some(self.write_one(identity, keys, Vec::new())?.1))
    }

    /// Starts a new epoch if one is due, in an entry of its own. Returns
    /// the sealed bytes to send to the person's other devices.
    pub fn rotate_if_due(
        &mut self,
        identity: &Identity,
        keys: &Keys,
    ) -> anyhow::Result<Option<Vec<u8>>> {
        if !self.rotation_due(identity) {
            return Ok(None);
        }
        // Whatever is due, nothing is written in a space this person has
        // not accepted, or has declined: an entry there would be their
        // acceptance (`spaces.md#holding-a-space`). The epoch is started
        // by the entry that accepts, if they ever do.
        let me = identity.id();
        if !self.space.as_ref().is_some_and(|s| s.accepted_by(&me)) {
            return Ok(None);
        }
        Ok(Some(self.write_one(identity, keys, Vec::new())?.1))
    }

    /// Writes one entry with `ops`. Returns the entry id and the sealed
    /// bytes to send to the person's other devices.
    pub fn write_one(
        &mut self,
        identity: &Identity,
        keys: &Keys,
        ops: Vec<SpaceOp>,
    ) -> anyhow::Result<(EntryId, Vec<u8>)> {
        may_sign(identity, keys)?;
        let rotate = self.rotation_due(identity);
        let space = self
            .space
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("space not open yet"))?;
        let sealed = if rotate {
            let pk = identity
                .enc
                .first()
                .ok_or_else(|| anyhow::anyhow!("no encryption key"))?
                .public_key()
                .clone();
            let mut recipients = vec![&pk];
            recipients.extend(self.member_keys.iter());
            let (id, s, _) = space.rotate_entry(
                &identity.log,
                &keys.device.signing,
                &recipients,
                ops,
                Some(now_ms()),
            )?;
            // It has been started: what the same write holds besides goes
            // under it. Whether another is due is worked out again when
            // the write is done ([`Core::settle`]).
            self.leave_out = false;
            (id, s)
        } else {
            space.write_entry(&identity.log, &keys.device.signing, ops, Some(now_ms()))?
        };
        let (id, sealed) = sealed;
        if !space.validity().is_valid(&id) {
            tracing::warn!(
                "space {}: own entry {} is not valid",
                short(&self.id),
                short(&id)
            );
        }
        let bytes = sealed.encode();
        let sid = sealed.sealed_id();
        self.persist(&[(sid, bytes.clone())])?;
        self.version += 1;
        Ok((id, bytes))
    }

    /// Writes `keep` ops on every head, set aside or not
    /// ([`Space::write_keeps`]). Returns the sealed bytes.
    pub fn write_keeps(
        &mut self,
        identity: &Identity,
        keys: &Keys,
        ops: Vec<SpaceOp>,
    ) -> anyhow::Result<Vec<u8>> {
        may_sign(identity, keys)?;
        let space = self
            .space
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("space not open yet"))?;
        let (_, sealed) = space.write_keeps(&identity.log, &keys.device.signing, ops)?;
        let bytes = sealed.encode();
        self.persist(&[(sealed.sealed_id(), bytes.clone())])?;
        self.version += 1;
        Ok(bytes)
    }

    /// Adds members to a group in one entry, with the current key wrapped
    /// for them (`profiles.md#group`). Returns the sealed bytes.
    pub fn add_members(
        &mut self,
        identity: &Identity,
        keys: &Keys,
        added: &[([u8; 32], HybridPublicKey)],
        role: u64,
        ops: Vec<SpaceOp>,
    ) -> anyhow::Result<Vec<u8>> {
        let mine = identity
            .enc
            .first()
            .ok_or_else(|| anyhow::anyhow!("no encryption key"))?
            .public_key()
            .clone();
        // A new epoch that is due starts in this entry, wrapped for those
        // added too (`spaces.md#when-to-rotate`).
        let due = self.rotation_due(identity);
        let space = self
            .space
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("space not open yet"))?;
        let adding: Vec<_> = added.iter().map(|(w, k)| (*w, role, k)).collect();
        let mut everyone = vec![&mine];
        everyone.extend(self.member_keys.iter());
        let sealed = if due {
            let mut all: Vec<SpaceOp> = added
                .iter()
                .map(|(who, _)| SpaceOp::add_member(*who, role))
                .collect();
            all.extend(ops);
            everyone.extend(added.iter().map(|(_, k)| k));
            let signing = &keys.device.signing;
            let time = Some(now_ms());
            space
                .rotate_entry(&identity.log, signing, &everyone, all, time)?
                .1
        } else {
            space.add_members(
                &identity.log,
                &keys.device.signing,
                &adding,
                ops,
                Some(now_ms()),
            )?
        };
        let bytes = sealed.encode();
        self.persist(&[(sealed.sealed_id(), bytes.clone())])?;
        self.version += 1;
        Ok(bytes)
    }

    /// Writes one entry with `ops` that does not descend from any of
    /// `exclude` ([`Space::write_concurrent`]): for local changes made
    /// without having seen those entries. Refused while an epoch rotation
    /// is due, or when the current epoch began after `exclude`.
    pub fn write_concurrent(
        &mut self,
        identity: &Identity,
        keys: &Keys,
        exclude: &[EntryId],
        ops: Vec<SpaceOp>,
    ) -> anyhow::Result<(EntryId, Vec<u8>)> {
        may_sign(identity, keys)?;
        if self.rotation_due(identity) {
            anyhow::bail!("an epoch rotation is due");
        }
        let space = self
            .space
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("space not open yet"))?;
        let (id, sealed) = space.write_concurrent(
            &identity.log,
            &keys.device.signing,
            exclude,
            ops,
            Some(now_ms()),
        )?;
        let bytes = sealed.encode();
        let sid = sealed.sealed_id();
        self.persist(&[(sid, bytes.clone())])?;
        self.version += 1;
        Ok((id, bytes))
    }

    /// Writes `ops`, split over as many entries as their size needs.
    pub fn write(
        &mut self,
        identity: &Identity,
        keys: &Keys,
        ops: Vec<SpaceOp>,
    ) -> anyhow::Result<Vec<(EntryId, Vec<u8>)>> {
        let mut out = Vec::new();
        for batch in split_ops(ops) {
            out.push(self.write_one(identity, keys, batch)?);
        }
        Ok(out)
    }
}

/// Whether this device may sign for its person: it is in their log, and
/// that log is one this software can check (D112: a log naming a base it
/// does not know relies on no key, this device's included).
fn may_sign(identity: &Identity, keys: &Keys) -> anyhow::Result<()> {
    let st = identity.state();
    if st.unknown_base.is_some() {
        anyhow::bail!("Update to check your identity: another of your devices moved it on");
    }
    if st.power(&keys.key()).is_none() {
        anyhow::bail!("this device was removed");
    }
    Ok(())
}

/// [`Holder::keep_foreign`], on the list alone.
fn keep_foreign_in(
    foreign: &mut Vec<SealedEntry>,
    ids: &mut std::collections::HashSet<[u8; 32]>,
    s: SealedEntry,
) {
    if s.wraps().is_some() && ids.insert(s.sealed_id()) {
        foreign.push(s);
    }
}

/// Splits ops into batches small enough for one entry each.
pub fn split_ops(ops: Vec<SpaceOp>) -> Vec<Vec<SpaceOp>> {
    let mut out = Vec::new();
    let mut cur = Vec::new();
    let mut size = 0;
    for op in ops {
        let n = op.record().encode().len() + 8;
        if !cur.is_empty() && size + n > MAX_ENTRY_OPS_BYTES {
            out.push(std::mem::take(&mut cur));
            size = 0;
        }
        size += n;
        cur.push(op);
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Everything the daemon holds.
pub struct Core {
    paths: Paths,
    /// This device's keys.
    pub keys: Arc<Keys>,
    /// The identity, once this device has one.
    pub identity: Option<Identity>,
    /// Spaces held.
    pub spaces: BTreeMap<SpaceId, Holder>,
    /// Identity entries received before this device joined the identity.
    joining: Vec<Vec<u8>>,
    /// Other people's identity logs.
    pub others: BTreeMap<[u8; 32], OtherLog>,
    /// Entries of a log whose genesis has not arrived yet.
    arriving: HashMap<[u8; 32], Vec<Vec<u8>>>,
    /// What every identity log held means, each evaluated with the others
    /// at hand: what the spaces judge their authors by. Worked out again
    /// when a log changes, and not otherwise.
    logs: Vec<Arc<IdentityState>>,
    /// This is a recovery helper's: it holds what guardians' personas give
    /// it for the recovery (D80).
    pub takes_recovery_copies: bool,
    /// The spaces reconciled with a peer that holds them since this device
    /// started: a successor is posted again into only once it is.
    pub synced: std::collections::HashSet<SpaceId>,
}

/// A relationship space taken from its genesis
/// ([`Core::take_relationship_back`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TakenBack {
    /// The space.
    pub space: SpaceId,
    /// It was held here already.
    pub held: bool,
    /// This person made it.
    pub ours: bool,
}

impl TakenBack {
    /// Whether it shows that this person had the other as a contact: the
    /// space was here already, or this person made it.
    pub fn had_them(&self) -> bool {
        self.held || self.ours
    }
}

/// The most a copy held for someone takes on this device: past it, nothing
/// more of it is taken (D80: about the size of their account).
pub const HELD_CAP: u64 = 64 << 20;

/// What a change to the identity log means for the rest of the daemon.
#[derive(Debug, Default)]
pub struct IdentityChange {
    /// The log changed.
    pub changed: bool,
    /// This device just joined the identity.
    pub joined: bool,
}

impl Core {
    /// Loads everything from disk.
    pub fn load(paths: &Paths, keys: Arc<Keys>) -> anyhow::Result<Core> {
        // Never opened as far as it goes: a store of another format is
        // refused whole (`format.rs`).
        crate::format::check(paths)?;
        let mut core = Core {
            paths: paths.clone(),
            keys,
            identity: None,
            spaces: BTreeMap::new(),
            joining: Vec::new(),
            others: BTreeMap::new(),
            arriving: HashMap::new(),
            logs: Vec::new(),
            takes_recovery_copies: false,
            synced: Default::default(),
        };
        if paths.identity_log().exists() {
            let (file, records) = AppendLog::open(&paths.identity_log())?;
            core.identity = Some(Self::build_identity(file, records, &core.keys)?);
        }
        if core.identity.is_some() {
            core.load_others()?;
            core.read_logs();
            if let Ok(rd) = std::fs::read_dir(paths.spaces()) {
                for d in rd.flatten() {
                    let name = d.file_name().to_string_lossy().into_owned();
                    let Ok(b) = hex::decode(&name) else { continue };
                    let Ok(id) = <[u8; 32]>::try_from(&b[..]) else {
                        continue;
                    };
                    core.open_space(id)?;
                }
            }
            core.settle_all();
        }
        Ok(core)
    }

    fn load_others(&mut self) -> anyhow::Result<()> {
        let Ok(rd) = std::fs::read_dir(self.paths.others()) else {
            return Ok(());
        };
        for d in rd.flatten() {
            let (file, records) = AppendLog::open(&d.path())?;
            let mut entries = Vec::new();
            let mut locs = HashMap::new();
            let mut set = MemSet::new();
            for (loc, b) in records {
                let e = IdentityEntry::decode(&b)?;
                locs.insert(e.id(), loc);
                set.insert(e.id());
                entries.push(e);
            }
            let named = d.file_name().to_string_lossy().into_owned();
            let at = entries
                .iter()
                .position(|e| e.is_genesis() && hex::encode(e.id()) == named)
                .or_else(|| entries.iter().position(|e| e.is_genesis()));
            let Some(at) = at else {
                continue;
            };
            let mut log = IdentityLog::from_genesis(entries.remove(at))?;
            for e in entries {
                let _ = log.insert_any(e);
            }
            // already stored
            let _ = log.take_attached();
            let other = OtherLog {
                log,
                file,
                locs,
                set,
            };
            self.others.insert(other.log.id(), other);
        }
        Ok(())
    }

    /// Adds entries of another person's identity log, the first of which
    /// may come in any order. Returns whether the log changed.
    pub fn ingest_other(
        &mut self,
        identity: [u8; 32],
        objects: &[Vec<u8>],
    ) -> anyhow::Result<bool> {
        if !self.others.contains_key(&identity) {
            let arriving = self.arriving.entry(identity).or_default();
            arriving.extend(objects.iter().cloned());
            let genesis = arriving
                .iter()
                .filter_map(|b| IdentityEntry::decode(b).ok())
                .find(|e| e.is_genesis() && e.identity() == identity);
            let Some(genesis) = genesis else {
                return Ok(false);
            };
            let (genesis_id, bytes) = (genesis.id(), genesis.encode());
            std::fs::create_dir_all(self.paths.others())?;
            let path = self.paths.others().join(hex::encode(identity));
            let (file, _) = AppendLog::open(&path)?;
            let mut other = OtherLog {
                log: IdentityLog::from_genesis(genesis)?,
                file,
                locs: HashMap::new(),
                set: MemSet::new(),
            };
            other.keep(genesis_id, &bytes)?;
            self.others.insert(identity, other);
            let held = self.arriving.remove(&identity).unwrap_or_default();
            let other = self.others.get_mut(&identity).expect("inserted");
            other.ingest(&held)?;
            self.settle_all();
            return Ok(true);
        }
        let other = self.others.get_mut(&identity).expect("checked");
        let changed = other.ingest(objects)?;
        if changed {
            self.settle_all();
        }
        Ok(changed)
    }

    /// The identity whose log has `label`, of those this device keeps.
    pub fn other_of_label(&self, label: &[u8; 32]) -> Option<[u8; 32]> {
        // This person is a member of their own spaces, and their log is
        // nobody else's.
        let me = self.identity.as_ref().map(|i| i.id());
        let members = self
            .spaces
            .values()
            .filter_map(|h| h.space.as_ref())
            .flat_map(|s| s.validity().members.iter().map(|m| m.identity));
        self.contacts()
            .into_iter()
            .map(|c| c.identity)
            .chain(self.others.keys().copied())
            .chain(members)
            .filter(|id| Some(*id) != me)
            .find(|id| identity_log_label(id) == *label)
    }

    /// This person's contacts, from the account space.
    pub fn contacts(&self) -> Vec<cardinal_space::account::ContactRecord> {
        self.account()
            .and_then(|a| a.space.as_ref())
            .map(|s| cardinal_space::account::contacts(s.state()))
            .unwrap_or_default()
    }

    /// The ops of a change to `who`'s contact
    /// ([`cardinal_space::account::contact_change`]): the records of theirs
    /// merged first where there are two, and the change set on what is
    /// left. Empty without an account, or with no record of them.
    pub fn contact_ops(
        &self,
        who: &[u8; 32],
        changes: &[(u64, Option<cardinal_encoding::Value>)],
    ) -> Vec<SpaceOp> {
        self.account()
            .and_then(|a| a.space.as_ref())
            .map(|s| cardinal_space::account::contact_change(s, who, changes))
            .unwrap_or_default()
    }

    /// The spaces shared with anyone, with the other members who have not
    /// left and whom this person has not refused.
    pub fn shared_spaces(&self) -> Vec<(SpaceId, Vec<[u8; 32]>)> {
        let me = self.identity.as_ref().map(|i| i.id());
        let contacts = self.contacts();
        let refused = |who: &[u8; 32]| contacts.iter().any(|c| c.identity == *who && c.refused);
        let mut out = Vec::new();
        for (id, h) in &self.spaces {
            let Some(space) = h.space.as_ref() else {
                continue;
            };
            let members = space.present().into_iter();
            let others: Vec<[u8; 32]> = members.filter(|m| Some(*m) != me && !refused(m)).collect();
            if !others.is_empty() {
                out.push((*id, others));
            }
        }
        out
    }

    /// This person's hosts with a mailbox: each grant and the device serving
    /// it. The grant is what says so: an explicit host's where its device
    /// node says it is a host, and one a device of the person's made by
    /// naming itself (D72) whatever its device node says, since only that
    /// device writes or takes away its grant. Everything that asks whether
    /// a device of the person's has a mailbox (`status`, `hosting`, the
    /// reach nodes) asks this.
    pub fn mailboxes(&self) -> Vec<(cardinal_space::grant::Grant, KeyId)> {
        let Some(space) = self.account().and_then(|a| a.space.as_ref()) else {
            return Vec::new();
        };
        let devices = cardinal_space::account::devices(space.state());
        let hosting = |key: &KeyId| devices.iter().any(|d| d.key == *key && d.is_host);
        let device = |key: &KeyId| devices.iter().any(|d| d.key == *key);
        self.own_hosts()
            .into_iter()
            .filter(|(g, signer)| {
                g.services.contains(&cardinal_space::grant::MAILBOX)
                    && (hosting(signer) || (crate::outside::is_self_named(g) && device(signer)))
            })
            .collect()
    }

    /// This person's own devices that are their host
    /// (`hosts.md#a-persons-own-host`, D107), each as the grant its device
    /// node stands for: field 4 says it is a host, field 5 that it keeps a
    /// mailbox, field 6 where it is reached, its link key is the identity
    /// log's, and it serves with storage too where the account says it is
    /// a restore point (a host by the person's act, not one that named
    /// itself). A device whose node says none of that yet, and that granted
    /// itself as 0.1.29 did, is read from that grant until it writes its
    /// node: the grant says what the node will.
    pub fn own_hosts(&self) -> Vec<(cardinal_space::grant::Grant, KeyId)> {
        use cardinal_space::grant::{Grant, MAILBOX, RELAY, RENDEZVOUS, STORAGE};
        let (Some(space), Some(ident)) = (
            self.account().and_then(|a| a.space.as_ref()),
            self.identity.as_ref(),
        ) else {
            return Vec::new();
        };
        let st = space.state();
        let me = ident.id();
        let keys = ident.state();
        let mut out = Vec::new();
        let devices = cardinal_space::account::devices(st);
        for d in &devices {
            if !d.is_host || d.endpoints.is_empty() {
                continue;
            }
            let Some(link_key) = keys.keys.get(&d.key).and_then(|k| k.link_key.clone()) else {
                continue;
            };
            let mut services = Vec::new();
            if d.mailbox {
                services.push(MAILBOX);
            }
            if cardinal_space::account::is_restore_point(st, &d.key) {
                services.push(STORAGE);
            }
            services.extend([RENDEZVOUS, RELAY]);
            let grant = Grant {
                host: me,
                served: me,
                services,
                quota: None,
                storage_bytes: None,
                retention_days: None,
                endpoints: d.endpoints.clone(),
                link_key,
            };
            out.push((grant, d.key));
        }
        let written = |k: &KeyId| out.iter().any(|(_, d)| d == k);
        let legacy: Vec<_> = cardinal_space::account::hosts(st)
            .iter()
            .filter_map(|h| Grant::open(&h.grant))
            .filter(|(g, signer)| g.host == me && g.served == me && !written(signer))
            .collect();
        out.extend(legacy);
        out
    }

    /// Every host and token `who` gives in a space, in their reach node
    /// (`profiles.md#reach`). Empty if they gave none, or said nowhere.
    pub fn reach_of(
        &self,
        space: &SpaceId,
        who: &[u8; 32],
    ) -> Vec<cardinal_space::relationship::Reach> {
        let Some(h) = self.spaces.get(space).and_then(|h| h.space.as_ref()) else {
            return Vec::new();
        };
        cardinal_space::relationship::reach_of(h, who)
    }

    /// Whether `who` has set their reach node in a space, if only to say
    /// nowhere.
    pub fn reach_is_set(&self, space: &SpaceId, who: &[u8; 32]) -> bool {
        let h = self.spaces.get(space).and_then(|h| h.space.as_ref());
        h.is_some_and(|h| cardinal_space::relationship::reach_is_set(h.state(), who))
    }

    /// Every blob reference in anything this device holds of any space:
    /// in any op of any entry it could open, valid or not, waiting for its
    /// parents or not, whatever the profile and wherever in the op it is.
    /// Current values, values in conflict and old versions are all among
    /// them. With that go the reasons it may not be all: a space that is
    /// held and not open here, and entries that no key here opens.
    pub fn named_blobs(&self) -> (Vec<cardinal_blob::BlobRef>, Vec<String>) {
        use crate::cleanup::refs_in;
        let mut refs = std::collections::HashSet::new();
        let mut unsure = Vec::new();
        for (id, h) in &self.spaces {
            let Some(sp) = h.space.as_ref() else {
                if h.set.len() > 0 {
                    unsure.push(format!(
                        "the space {} is held and cannot be opened here, so nothing says \
                         what it names",
                        short(id)
                    ));
                }
                continue;
            };
            if !h.pending.is_empty() {
                unsure.push(format!(
                    "{} entries of the space {} cannot be opened here yet, so nothing says \
                     what they name",
                    h.pending.len(),
                    short(id)
                ));
            }
            let here = sp.dag().iter().map(|(_, e)| e);
            for e in here.chain(sp.dag().held_values()) {
                for op in e.ops() {
                    op.record().iter().for_each(|(_, x)| refs_in(x, &mut refs));
                }
            }
        }
        (refs.into_iter().collect(), unsure)
    }

    /// The members of a space, this person aside, who are not their
    /// contacts and have not left: whoever a reach node set there would
    /// tell where this person's hosts are, and who has no host of theirs
    /// already (`hosts.md#telling-others-where-to-reach-you`). Someone
    /// refused is not a contact for this.
    pub fn not_contacts_in(&self, space: &SpaceId) -> Vec<[u8; 32]> {
        let me = self.identity.as_ref().map(|i| i.id());
        let Some(sp) = self.spaces.get(space).and_then(|h| h.space.as_ref()) else {
            return Vec::new();
        };
        let contacts = self.contacts();
        let known = |who: &[u8; 32]| contacts.iter().any(|c| c.identity == *who && !c.refused);
        let others = sp.present().into_iter();
        others.filter(|m| Some(*m) != me && !known(m)).collect()
    }

    /// Whether every other member of a space who has not left is a
    /// trusted contact of this person's, refused by none: where a device
    /// that named itself as a host names itself unasked (D72). The other members' trust is not asked: only the
    /// person's.
    pub fn among_trusted(&self, space: &SpaceId) -> bool {
        let me = self.identity.as_ref().map(|i| i.id());
        let Some(sp) = self.spaces.get(space).and_then(|h| h.space.as_ref()) else {
            return false;
        };
        let contacts = self.contacts();
        let trusted = |who: &[u8; 32]| contacts.iter().any(|c| c.identity == *who && c.connects());
        let mut others = sp.present().into_iter().filter(|m| Some(*m) != me);
        others.all(|m| trusted(&m))
    }

    /// What this person's reach node in a space tells, and whom.
    pub fn telling(&self, space: &SpaceId) -> Telling {
        let Some(me) = self.identity.as_ref().map(|i| i.id()) else {
            return Telling::default();
        };
        let Some(sp) = self.spaces.get(space).and_then(|h| h.space.as_ref()) else {
            return Telling::default();
        };
        let who = self.not_contacts_in(space);
        let values = sp.state().reach_values(&me, 1);
        let since: Vec<EntryId> = values.iter().map(|v| v.entry).collect();
        let due = self.spaces.get(space).map(|h| &h.arrivals.due);
        let due = |m: &&[u8; 32]| due.is_some_and(|d| d.values().any(|w| *w == hex::encode(m)));
        let hosts = self.mailboxes();
        let endpoints = hosts.iter().flat_map(|(g, _)| g.endpoints.iter());
        let named = self.reach_of(space, &me);
        let kept = self.spaces.get(space).and_then(|h| h.kept_yes.as_ref());
        let stands = kept.is_some_and(|k| k.list_set_by == list_set_by(sp, &me));
        let is_named = |key: &[u8; 32]| named.iter().any(|r| r.host == *key);
        let unnamed = hosts.iter().filter(|(g, _)| !is_named(g.link_key.x25519()));
        let here = self.keys.key();
        let own_unnamed = unnamed.clone().any(|(_, device)| *device == here);
        let own_self_named = hosts
            .iter()
            .any(|(g, device)| *device == here && crate::outside::is_self_named(g));
        let no = self.hosts_no(space);
        let joined = self.is_joined(space);
        let own_not_here = hosts
            .iter()
            .any(|(g, device)| *device == here && no.not_this(g.link_key.x25519()));
        Telling {
            said_no: no.no_hosts,
            own_not_here,
            not_here: no.not_these.iter().map(|(_, h)| *h).collect(),
            shared: !named.is_empty(),
            set: !since.is_empty(),
            two: since.len() > 1,
            waiting: stands && named.is_empty() && joined,
            hosted: !hosts.is_empty(),
            unnamed: unnamed.count(),
            own_unnamed,
            own_self_named,
            trusted_only: self.among_trusted(space),
            joined,
            left: sp.has_left(&me),
            relationship: sp.profile() == Profile::RELATIONSHIP,
            late: who.iter().filter(due).copied().collect(),
            who,
            what: endpoints.map(|e| e.to_string()).collect(),
        }
    }

    /// Which of `messages` in a space this person has read, as their own
    /// devices know it: those their read marker comes after, and those the
    /// read position the account keeps while read markers are off comes
    /// after (`profiles.md#relationship`).
    pub fn read_here(&self, space: &SpaceId, messages: &[relationship::Message]) -> Vec<bool> {
        let (Some(me), Some(sp)) = (
            self.me(),
            self.spaces.get(space).and_then(|h| h.space.as_ref()),
        ) else {
            return vec![false; messages.len()];
        };
        let mut read = relationship::read_by(sp, &me, messages);
        let acc = self.account().and_then(|a| a.space.as_ref());
        let at = acc
            .map(|a| account::read_up_to(a.state(), space))
            .unwrap_or_default();
        let dag = sp.dag();
        for pos in at {
            let Some(upto) = messages.iter().find(|m| m.id == pos) else {
                continue;
            };
            for (m, r) in messages.iter().zip(read.iter_mut()) {
                *r |= dag.is_ancestor_or_self(&m.entry, &upto.entry);
            }
        }
        read
    }

    /// A number that changes whenever any space held may have: for what
    /// is worked out from them and kept, as the keys of contacts' tags.
    pub fn state_version(&self) -> u64 {
        let all = self.spaces.values().map(|h| h.version);
        all.fold(self.spaces.len() as u64, |a, v| {
            a.wrapping_mul(31).wrapping_add(v)
        })
    }

    /// Whether this person is in a space: they accepted it by an entry of
    /// theirs there, or, having joined with nothing to say there, their
    /// account has a node for it that is not a decline (D75: a device
    /// writes when it has something to say), and they have not left it.
    /// Leaving deletes that node, so an offer made again asks afresh.
    pub fn is_joined(&self, space: &SpaceId) -> bool {
        let Some(me) = self.me() else { return false };
        let Some(sp) = self.spaces.get(space).and_then(|h| h.space.as_ref()) else {
            return false;
        };
        joined_in(
            self.account().and_then(|a| a.space.as_ref()),
            sp,
            space,
            &me,
        )
    }

    /// What this person's account records of a no to naming their hosts
    /// in a space (D75).
    /// What is recorded for a space it succeeds holds for it
    /// (`profiles.md#account`, "A successor takes its place").
    pub fn hosts_no(&self, space: &SpaceId) -> account::HostsNo {
        match self.account().and_then(|h| h.space.as_ref()) {
            Some(acc) => account::hosts_no_in(acc.state(), &self.chain(space)),
            None => account::HostsNo::default(),
        }
    }

    /// The entries whose lists this person's reach node in a space holds,
    /// in hex, sorted: with [`telling`](Self::telling), what a write of
    /// the list is decided on, and looked at again before it is made.
    pub fn list_set_by(&self, space: &SpaceId) -> Vec<String> {
        let me = self.identity.as_ref().map(|i| i.id());
        let sp = self.spaces.get(space).and_then(|h| h.space.as_ref());
        match (me, sp) {
            (Some(me), Some(sp)) => list_set_by(sp, &me),
            _ => Vec::new(),
        }
    }

    /// Keeps the person's yes on this device, to finish when a host can
    /// be reached: against the list as it is set now, so call it after
    /// whatever this device wrote for the act itself.
    pub fn keep_yes(&mut self, space: &SpaceId) {
        let Some(me) = self.identity.as_ref().map(|i| i.id()) else {
            return;
        };
        let Some(sp) = self.spaces.get(space).and_then(|h| h.space.as_ref()) else {
            return;
        };
        let list_set_by = list_set_by(sp, &me);
        let adds = sp.judge().valid_adds().into_iter();
        let present = Some(adds.map(|(_, add)| hex::encode(add)).collect());
        let kept = KeptYes {
            list_set_by,
            present,
        };
        self.set_kept_yes(space, Some(kept));
    }

    /// Gives up a yes this device kept, if it kept one.
    pub fn drop_yes(&mut self, space: &SpaceId) {
        self.set_kept_yes(space, None);
    }

    fn set_kept_yes(&mut self, space: &SpaceId, kept: Option<KeptYes>) {
        let Some(h) = self.spaces.get_mut(space).filter(|h| h.kept_yes != kept) else {
            return;
        };
        h.kept_yes = kept;
        h.version += 1;
        let saved = match &h.kept_yes {
            Some(k) => serde_json::to_vec(k)
                .map_err(std::io::Error::other)
                .and_then(|bytes| crate::paths::write_private(&h.kept_yes_at, &bytes, 0o600)),
            None => match std::fs::remove_file(&h.kept_yes_at) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            },
        };
        if let Err(e) = saved {
            tracing::warn!("space {}: keeping a yes for later: {e}", short(space));
        }
    }

    /// Gives up a kept yes that the list has been set since, by any
    /// device, or whose person has left the space.
    fn judge_kept_yes(&mut self, space: &SpaceId) {
        let Some(me) = self.identity.as_ref().map(|i| i.id()) else {
            return;
        };
        let Some(h) = self.spaces.get(space) else {
            return;
        };
        let (Some(kept), Some(sp)) = (h.kept_yes.as_ref(), h.space.as_ref()) else {
            return;
        };
        if kept.list_set_by != list_set_by(sp, &me) || sp.has_left(&me) {
            self.drop_yes(space);
        }
    }

    /// What this device sets its person's reach node in a space to now
    /// for the sake of its own entry there, on its own (D70,
    /// `hosts.md#telling-others-where-to-reach-you`): the list as it
    /// reads, each host once, with only the entry that names this device
    /// changed. `None` if nothing is due, as wherever the list does not
    /// name this device.
    ///
    /// - A device that serves no longer takes itself out: `host` (its own
    ///   setting) says it is no host, and its account names it as none.
    /// - A host gives its entry a `fresh` token where the one there is not
    ///   `active` here, and the `endpoints` its grant gives now.
    ///
    /// Whether another device still serves is that device's to know, and
    /// nothing here asks: an entry whose device is off or gone stays until
    /// that device, or the person, takes it out.
    pub fn own_entry_due(
        &self,
        space: &SpaceId,
        host: bool,
        endpoints: Option<&[cardinal_space::grant::Endpoint]>,
        active: impl Fn(&[u8; 16]) -> bool,
        fresh: impl FnMut() -> [u8; 16],
    ) -> Option<Vec<cardinal_space::relationship::Reach>> {
        let me = self.identity.as_ref()?.id();
        if !self.telling(space).keeps_current() {
            return None;
        }
        // Nothing is written in a space that has ended: its successor
        // carried the entry, and it is kept there.
        let open = self.spaces.get(space).and_then(|h| h.space.as_ref());
        if open.is_none_or(|s| s.ended()) {
            return None;
        }
        let here = *self.keys.link.public_key().x25519();
        let mut reach = self.reach_of(space, &me);
        if !reach.iter().any(|r| r.host == here) {
            return None;
        }
        // A succession that left someone out is a change of epoch for
        // everyone at once: a host gives the successor a token of its own
        // in place of the one it carried, which whoever was left out knew
        // (`hosts.md#delivery-tokens`, "A successor"). The old one still
        // serves whoever has not followed yet.
        let replaced = self.carried_tokens_to_replace(space, &me);
        let active = |t: &[u8; 16]| active(t) && !replaced.contains(t);
        if host {
            let mut kept = reach.clone();
            let changed = crate::mailbox::kept_current(&mut kept, &here, endpoints, active, fresh);
            if !changed {
                return None;
            }
            // A device that named itself (D72) gives a new address or
            // token only where every other member is still a trusted
            // contact; anywhere else it takes itself out instead.
            let self_named = self
                .mailboxes()
                .iter()
                .any(|(g, device)| *device == self.keys.key() && crate::outside::is_self_named(g));
            if self_named && !self.among_trusted(space) {
                reach.retain(|r| r.host != here);
                return Some(reach);
            }
            return Some(kept);
        }
        if self.hosts_here() {
            // between the two: turning hosting on or off writes the
            // account first, and this waits for the setting
            return None;
        }
        reach.retain(|r| r.host != here);
        Some(reach)
    }

    /// The tokens of `me`'s that a successor carried from a space it left
    /// someone out of, and that `me` has not given in the successor itself:
    /// to be replaced there.
    fn carried_tokens_to_replace(&self, space: &SpaceId, me: &[u8; 32]) -> Vec<[u8; 16]> {
        let Some(sp) = self.spaces.get(space).and_then(|h| h.space.as_ref()) else {
            return Vec::new();
        };
        let Some(old) = sp.succeeds() else {
            return Vec::new();
        };
        let named: Vec<[u8; 32]> = cardinal_space::succession::genesis_members(sp)
            .into_iter()
            .map(|(w, _)| w)
            .collect();
        let was = self.spaces.get(&old).and_then(|h| h.space.as_ref());
        let left_out =
            was.is_some_and(|o| o.validity().identities().iter().any(|w| !named.contains(w)));
        if !left_out {
            return Vec::new();
        }
        let given: Vec<[u8; 16]> = cardinal_space::relationship::reach_ever(sp, me)
            .into_iter()
            .map(|r| r.token)
            .collect();
        let carried = cardinal_space::relationship::reach_of(sp, me).into_iter();
        carried
            .map(|r| r.token)
            .filter(|t| !given.contains(t))
            .collect()
    }

    /// Whether this device is a host of its person's with a mailbox, by
    /// its own account.
    pub fn hosts_here(&self) -> bool {
        let here = self.keys.key();
        self.mailboxes().iter().any(|(_, device)| *device == here)
    }

    /// The spaces whose list of this person's hosts names this device.
    pub fn spaces_naming_here(&self) -> Vec<SpaceId> {
        let Some(me) = self.identity.as_ref().map(|i| i.id()) else {
            return Vec::new();
        };
        let here = *self.keys.link.public_key().x25519();
        let named = |id: &&SpaceId| self.reach_of(id, &me).iter().any(|r| r.host == here);
        self.spaces.keys().filter(named).copied().collect()
    }

    /// Every token this person ever gave out for `host` in a space,
    /// whatever their list there says now (`profiles.md#reach`: each
    /// serves until it is revoked, named now or not).
    ///
    /// In a successor, every token given in the spaces it succeeds serves
    /// too, until it is replaced (`hosts.md#delivery-tokens`): the reach
    /// nodes its initial state carried came from them.
    pub fn tokens_given(&self, space: &SpaceId, host: &[u8; 32]) -> Vec<[u8; 16]> {
        let me = self.identity.as_ref().map(|i| i.id());
        let Some(me) = me else {
            return Vec::new();
        };
        let mut out: Vec<[u8; 16]> = Vec::new();
        let mut at = Some(*space);
        for _ in 0..64 {
            let Some(sp) = at.and_then(|s| self.spaces.get(&s)?.space.as_ref()) else {
                break;
            };
            let ever = cardinal_space::relationship::reach_ever(sp, &me).into_iter();
            out.extend(ever.filter(|r| r.host == *host).map(|r| r.token));
            at = sp.succeeds();
        }
        out.sort();
        out.dedup();
        out
    }

    /// Notes the additions to a space this device has not looked at yet
    /// ([`Arrivals`]). While the person's list there names no host there
    /// is nobody to tell of, and nothing is noted: whoever is there when
    /// they next share is whom they share with, unless the sharing is a
    /// yes this device kept from before they came ([`KeptYes`]). While it names one, each
    /// new addition is noted once. The person is to be told of someone who
    /// is not their contact and came while the hosts were named: no entry
    /// that began the naming has their addition in its past, so someone
    /// who left and was added again counts. Anyone else needs no telling,
    /// someone who is a contact now included: refusing them later does
    /// not bring them back.
    fn note_arrivals(&mut self, space: &SpaceId) {
        let Some(me) = self.identity.as_ref().map(|i| i.id()) else {
            return;
        };
        let Some(sp) = self.spaces.get(space).and_then(|h| h.space.as_ref()) else {
            return;
        };
        let was = &self.spaces[space].arrivals;
        let mut now = was.clone();
        if cardinal_space::relationship::reach_of(sp, &me).is_empty() {
            now.due.clear();
        } else {
            let adds = sp.judge().valid_adds().into_iter();
            let noted = |add: &EntryId| {
                let add = hex::encode(add);
                was.told.contains(&add) || was.due.contains_key(&add)
            };
            let fresh: Vec<([u8; 32], EntryId)> = adds.filter(|(_, add)| !noted(add)).collect();
            if fresh.is_empty() {
                return;
            }
            let began = cardinal_space::relationship::naming_began(sp, &me);
            let came = sp.added_after(&began);
            let strangers = self.not_contacts_in(space);
            // A yes this device kept, finished by it just now: whoever
            // was added since it was kept came after the yes, and was not
            // there when it was given.
            let here = self.keys.key();
            let by_this_device = |e: &EntryId| sp.entry(e).is_some_and(|e| e.signer() == here);
            let kept = self.spaces[space].kept_yes.as_ref();
            let kept = kept.filter(|_| began.iter().all(by_this_device));
            let present = kept.and_then(|k| k.present.as_ref());
            let after_yes = |add: &EntryId| present.is_some_and(|p| !p.contains(&hex::encode(add)));
            for (who, add) in fresh {
                let late = came.contains(&who) || after_yes(&add);
                if late && strangers.contains(&who) {
                    now.due.insert(hex::encode(add), hex::encode(who));
                } else {
                    now.told.insert(hex::encode(add));
                }
            }
        }
        if now != *was {
            self.keep_arrivals(space, now);
        }
    }

    fn keep_arrivals(&mut self, space: &SpaceId, now: Arrivals) {
        let Some(h) = self.spaces.get_mut(space) else {
            return;
        };
        h.arrivals = now;
        h.version += 1;
        let saved = serde_json::to_vec(&h.arrivals)
            .map_err(std::io::Error::other)
            .and_then(|bytes| crate::paths::write_private(&h.arrivals_at, &bytes, 0o600));
        if let Err(e) = saved {
            tracing::warn!("space {}: keeping who was told of: {e}", short(space));
        }
    }

    /// The person has been told, on this device, of everyone added to a
    /// space so far (`group-reach`): nobody there is left to tell of here.
    /// Another of their devices tells them in its own time.
    pub fn told_of_all(&mut self, space: &SpaceId) {
        let Some(sp) = self.spaces.get(space).and_then(|h| h.space.as_ref()) else {
            return;
        };
        let mut now = self.spaces[space].arrivals.clone();
        now.due.clear();
        let adds = sp.judge().valid_adds().into_iter();
        now.told.extend(adds.map(|(_, add)| hex::encode(add)));
        if now != self.spaces[space].arrivals {
            self.keep_arrivals(space, now);
        }
    }

    /// The groups this person is in where their reach node names their
    /// hosts and `who` is a member who has not left: where someone they
    /// refuse still reads the address. Software asks about these as part
    /// of refusing, on the device refused on
    /// (`hosts.md#telling-others-where-to-reach-you`); the relationship
    /// with that person is not among them.
    pub fn groups_naming_hosts_to(&self, who: &[u8; 32]) -> Vec<SpaceId> {
        let mut out = Vec::new();
        for (id, h) in &self.spaces {
            let Some(sp) = h.space.as_ref() else { continue };
            if sp.profile() != cardinal_space::group::GROUP || !sp.present().contains(who) {
                continue;
            }
            let t = self.telling(id);
            if t.shared && t.joined {
                out.push(*id);
            }
        }
        out
    }

    /// The space this person gave out a token in: in the list as it
    /// stands, or in any list they ever set there. A token serves until
    /// it is revoked, and what was left under one the list names no
    /// longer is opened like any other (`profiles.md#reach`).
    ///
    /// A token serves the successor of the space it was given in, and the
    /// one that stands here is what it opens: what is current in place of
    /// the space found.
    pub fn space_of_token(&self, token: &[u8; 16]) -> Option<SpaceId> {
        self.space_of_token_as_given(token)
            .map(|s| self.current(&s))
    }

    /// The space a token was given in, or one whose initial state carried
    /// it, whatever stands in its place.
    fn space_of_token_as_given(&self, token: &[u8; 16]) -> Option<SpaceId> {
        let me = self.identity.as_ref()?.id();
        let named = self.spaces.keys().copied().find(|id| {
            let reach = self.reach_of(id, &me);
            reach.iter().any(|r| r.token == *token)
        });
        named.or_else(|| {
            let open = self.spaces.iter();
            let mut open = open.filter_map(|(id, h)| Some((id, h.space.as_ref()?)));
            let given = |sp: &Space| {
                let ever = cardinal_space::relationship::reach_ever(sp, &me);
                ever.iter().any(|r| r.token == *token)
            };
            open.find(|(_, sp)| given(sp)).map(|(id, _)| *id)
        })
    }

    /// The space an envelope left under `token` and sealed under `epoch`
    /// is for, with its key: the space the token serves, or the one before
    /// or after it in a succession, whichever holds that epoch. A member
    /// who followed writes in the successor to those who have not yet,
    /// under the tokens of the old space (`hosts.md#delivery-tokens`).
    pub fn envelope_space(
        &self,
        token: &[u8; 16],
        epoch: &cardinal_space::EpochId,
    ) -> Option<(SpaceId, Option<cardinal_crypto::Zeroizing<[u8; 32]>>)> {
        let found = self.space_of_token(token)?;
        let mut chain = vec![found];
        let mut at = found;
        for _ in 0..64 {
            let sp = self.spaces.get(&at).and_then(|h| h.space.as_ref());
            match sp.and_then(|s| s.succeeds()) {
                Some(o) => {
                    chain.push(o);
                    at = o;
                }
                None => break,
            }
        }
        // the followers' successor, before this device has followed
        for (id, h) in &self.spaces {
            let sp = h.space.as_ref();
            if sp
                .and_then(|s| s.succeeds())
                .is_some_and(|o| chain.contains(&o))
            {
                chain.push(*id);
            }
        }
        for s in &chain {
            if let Some(key) = self.envelope_key_of(s, epoch) {
                return Some((*s, Some(key)));
            }
        }
        Some((found, None))
    }

    /// The current epoch of a space, and its envelope key.
    pub fn envelope_key(
        &self,
        space: &SpaceId,
    ) -> Option<(
        cardinal_space::EpochId,
        cardinal_crypto::Zeroizing<[u8; 32]>,
    )> {
        let h = self.spaces.get(space)?.space.as_ref()?;
        let epoch = h.current_epoch()?;
        Some((epoch, h.keyring().get(&epoch)?.mailbox_key()))
    }

    /// An epoch's envelope key.
    pub fn envelope_key_of(
        &self,
        space: &SpaceId,
        epoch: &cardinal_space::EpochId,
    ) -> Option<cardinal_crypto::Zeroizing<[u8; 32]>> {
        let h = self.spaces.get(space)?.space.as_ref()?;
        Some(h.keyring().get(epoch)?.mailbox_key())
    }

    /// Whether a sealed entry of a space is held, and counts. One that does
    /// not may be waiting for its author's log.
    pub fn entry_counts(&self, space: &SpaceId, sealed: &[u8]) -> bool {
        let Some(h) = self.spaces.get(space).and_then(|h| h.space.as_ref()) else {
            return false;
        };
        let id = *blake3::hash(sealed).as_bytes();
        h.sealed_entries()
            .any(|(entry, s)| s.sealed_id() == id && h.validity().valid.contains(entry))
    }

    /// The entries of a space that `device` signed, sealed, in log order:
    /// each after its parents, the newest last.
    pub fn entries_by(&self, space: &SpaceId, device: &KeyId) -> Vec<(EntryId, Vec<u8>)> {
        let Some(h) = self.spaces.get(space).and_then(|h| h.space.as_ref()) else {
            return Vec::new();
        };
        let mut out: Vec<(Option<usize>, EntryId, Vec<u8>)> = h
            .sealed_entries()
            .filter(|(id, _)| h.entry(id).is_some_and(|e| e.signer() == *device))
            .map(|(id, sealed)| (h.dag().position(id), *id, sealed.encode()))
            .collect();
        out.sort_by_key(|(at, _, _)| *at);
        out.into_iter()
            .map(|(_, id, sealed)| (id, sealed))
            .collect()
    }

    /// The labels of contacts' logs this device does not have yet.
    pub fn missing_logs(&self) -> Vec<[u8; 32]> {
        let me = self.identity.as_ref().map(|i| i.id());
        let contacts = self.contacts().into_iter().map(|c| c.identity);
        // And the members of the spaces here, whose writes their logs judge.
        let members = self
            .spaces
            .values()
            .filter_map(|h| h.space.as_ref())
            .flat_map(|s| s.validity().members.iter().map(|m| m.identity));
        let mut out: Vec<[u8; 32]> = Vec::new();
        for who in contacts.chain(members) {
            if Some(who) == me || self.others.contains_key(&who) {
                continue;
            }
            let label = identity_log_label(&who);
            if !out.contains(&label) {
                out.push(label);
            }
        }
        out
    }

    /// Whether `identity` is a member of the space `label` who has not left
    /// it, or `label` is this person's log, which every contact is entitled
    /// to. Nothing more of a space is sent to someone who left it
    /// (`spaces.md#members-and-roles`).
    pub fn shares(&self, identity: &[u8; 32], label: &[u8; 32]) -> bool {
        if Some(*label) == self.identity_label() {
            return self.others.contains_key(identity);
        }
        let open = self.spaces.get(label).and_then(|h| h.space.as_ref());
        open.is_some_and(|s| s.role_of(identity).is_some() && !s.has_left(identity))
    }

    /// Whether `identity` is a member of the space `label` who has left
    /// it. Nothing of it is sent them, and what they send of it is taken:
    /// a leave takes no role away, and an owner or admin who left comes
    /// back by sending the entry that adds them again (D89). Whatever
    /// they send is judged as anyone's is.
    pub fn left_member(&self, identity: &[u8; 32], label: &[u8; 32]) -> bool {
        let open = self.spaces.get(label).and_then(|h| h.space.as_ref());
        open.is_some_and(|s| s.role_of(identity).is_some() && s.has_left(identity))
    }

    /// The held copy nodes this person and `who` wrote in their relationship
    /// (`relationship::held`): (this person's, theirs).
    fn held_nodes(&self, who: &[u8; 32]) -> (Vec<[u8; 32]>, Vec<[u8; 32]>) {
        let me = self.me();
        let Some(c) = self.contacts().into_iter().find(|c| c.identity == *who) else {
            return (Vec::new(), Vec::new());
        };
        let Some(sp) = self.spaces.get(&c.space).and_then(|h| h.space.as_ref()) else {
            return (Vec::new(), Vec::new());
        };
        let all = cardinal_space::relationship::held(sp);
        let mine = all
            .iter()
            .filter(|(a, _)| Some(*a) == me)
            .map(|(_, l)| *l)
            .collect();
        let theirs = all
            .iter()
            .filter(|(a, _)| a == who)
            .map(|(_, l)| *l)
            .collect();
        (mine, theirs)
    }

    /// The sets this person gives `who` to hold for them, sealed (D80): its
    /// account, to a guardian; what a guardian holds, from their persona to
    /// a recovery helper. `who` may fetch them.
    pub fn held_given(&self, who: &[u8; 32]) -> Vec<[u8; 32]> {
        // to a guardian only while they are one, as the account marks them;
        // to a recovery helper, from a persona. Two nodes for one contact,
        // made at once on two devices, are one contact: given to only where
        // every node says so and none refuses them (`presence.rs`).
        if !holds_for(&self.contacts(), who) {
            return Vec::new();
        }
        let (mine, _) = self.held_nodes(who);
        mine.into_iter()
            .filter(|l| self.spaces.contains_key(l))
            .collect()
    }

    /// Takes a copy held for someone off this device.
    pub fn drop_held(&mut self, label: &[u8; 32]) {
        if self.spaces.remove(label).is_some() {
            let dir = Holder::dir(&self.paths, label);
            if let Err(e) = std::fs::remove_dir_all(&dir) {
                tracing::warn!("cannot remove {}: {e}", dir.display());
            }
        }
    }

    /// Whether a copy held for someone grew past [`HELD_CAP`].
    pub fn held_full(&self, label: &[u8; 32]) -> bool {
        let file = Holder::dir(&self.paths, label).join("entries.log");
        std::fs::metadata(file).is_ok_and(|m| m.len() > HELD_CAP)
    }

    /// The sets `who` gives this person to hold, which it takes: a person's
    /// account, where this person guards them through a persona; what a
    /// guardian's persona gives, on a recovery helper.
    /// The sets `who` names for this person to hold, past the cap or not.
    pub fn held_named_by(&self, who: &[u8; 32]) -> Vec<[u8; 32]> {
        self.held_nodes(who).1
    }

    pub fn held_taken(&self, who: &[u8; 32]) -> Vec<[u8; 32]> {
        let contact = self.contacts().into_iter().find(|c| c.identity == *who);
        let takes = contact.is_some_and(|c| {
            (self.takes_recovery_copies && c.recovery_of.is_some())
                || (c.recovery_of.is_none() && self.guards_through_persona(who))
        });
        if !takes {
            return Vec::new();
        }
        // A guardian holds one set for a person, the first they named: the
        // account. A helper holds at most two from each persona: the
        // account and that guardian's relationship with the person. No
        // more, whoever names more (a thief with a stolen device among
        // them).
        let most = if self.takes_recovery_copies { 2 } else { 1 };
        let mut out: Vec<[u8; 32]> = Vec::new();
        for l in self.held_nodes(who).1 {
            if !out.contains(&l) && out.len() < most {
                out.push(l);
            }
        }
        // and none past the cap, whatever is sent
        out.retain(|l| !self.held_full(l));
        out
    }

    /// Whether this person holds a guardian persona for `who`, not burned.
    pub fn guards_through_persona(&self, who: &[u8; 32]) -> bool {
        let Some(acc) = self.account().and_then(|a| a.space.as_ref()) else {
            return false;
        };
        cardinal_space::account::personas(acc.state())
            .iter()
            .any(|p| {
                p.purpose == cardinal_space::account::GUARDIAN_PURPOSE
                    && p.for_identity == Some(*who)
                    && !p.burned
            })
    }

    /// Whether `label` is a space `identity` offered this person that is not
    /// open here yet: what they send of it is taken, so it can be opened, and
    /// nothing of it goes back, since an offer can name any space at all.
    pub fn offered_here(&self, identity: &[u8; 32], label: &[u8; 32]) -> bool {
        let open = self.spaces.get(label).is_some_and(|h| h.space.is_some());
        !open && self.offers_from(identity).iter().any(|o| o.space == *label)
    }

    /// Whether `device` is a key the new root of a recovery in effect in
    /// `identity`'s log, as held here, added: a device of the person after
    /// their recovery, and nobody else.
    fn recovered_device(&self, identity: &[u8; 32], device: &KeyId) -> bool {
        let Some(other) = self.others.get(identity) else {
            return false;
        };
        let (log, st) = (&other.log, other.log.state());
        let Some(r) = log
            .recoveries()
            .into_iter()
            .rfind(|r| st.in_effect.contains(&r.entry))
        else {
            return false;
        };
        st.keys
            .get(device)
            .and_then(|info| log.get(&info.added_in))
            .is_some_and(|added| added.signer() == r.root)
    }

    /// Whether a recovered person's device `device` may sync `label` with
    /// this device although nothing of theirs in it counts here yet: only a
    /// device their recovery's new root added, and only their relationship
    /// with this person, or a space they started before it, its genesis
    /// theirs, signed by a key the recovery removed, set aside, and not a
    /// successor (`hosts.md#restore`, D80, D81). Their keeps can then reach
    /// it, and what they started stands again. Nothing an offer says gives
    /// anything: the genesis is theirs by its signature.
    pub fn recovered_owns(&self, identity: &[u8; 32], device: &KeyId, label: &[u8; 32]) -> bool {
        if !self.recovered_device(identity, device) {
            return false;
        }
        let theirs = self
            .contacts()
            .iter()
            .any(|c| c.identity == *identity && c.space == *label && !c.refused);
        theirs || self.started_before_recovery(identity, label)
    }

    /// Whether `label` is a space held here that `identity` started with a
    /// key their log has since removed, which falls here until they keep
    /// it: its genesis theirs, set aside, and not a successor's.
    fn started_before_recovery(&self, identity: &[u8; 32], label: &[u8; 32]) -> bool {
        let Some(other) = self.others.get(identity) else {
            return false;
        };
        let Some(sp) = self.spaces.get(label).and_then(|h| h.space.as_ref()) else {
            return false;
        };
        let Some(g) = sp.dag().get(label) else {
            return false;
        };
        let st = other.log.state();
        // a successor, only where a keep of theirs, by another device of
        // theirs since removed, kept it before the loss
        let kept_before = || {
            let dag = sp.dag();
            dag.log_order().iter().any(|y| {
                dag.get(y).is_some_and(|e| {
                    e.author() == *identity
                        && st.removed().any(|k| *k == e.signer())
                        && e.ops().iter().any(|o| {
                            matches!(o.body(), SpaceOpBody::Keep { key, entries }
                                if *key == g.signer() && entries.contains(label))
                        })
                })
            })
        };
        (sp.succeeds().is_none() || kept_before())
            && g.author() == *identity
            && sp.validity().unwitnessed.contains(label)
            && st.removed().any(|k| *k == g.signer())
    }

    /// The other side of [`Core::started_before_recovery`], on this
    /// person's recovered device: where `label` is a space held here that
    /// they started with a key their recovery removed, whose genesis falls
    /// here until a keep of theirs lists it, those its genesis names, but
    /// this person. Nothing of it counts here yet, so nobody is in it; the
    /// keep another of their old devices wrote before the loss (a move
    /// they confirmed, D83) is with them, and this device must fetch it to
    /// write it again ([`Core::keep_earlier_keeps`]). Empty once it stands.
    pub fn own_fallen_with(&self, label: &SpaceId) -> Vec<[u8; 32]> {
        let Some(ident) = self.identity.as_ref() else {
            return Vec::new();
        };
        let Some(sp) = self.spaces.get(label).and_then(|h| h.space.as_ref()) else {
            return Vec::new();
        };
        let Some(g) = sp.dag().get(label) else {
            return Vec::new();
        };
        let me = ident.id();
        if g.author() != me
            || !ident.state().is_removed(&g.signer())
            || !sp.validity().unwitnessed.contains(label)
        {
            return Vec::new();
        }
        cardinal_space::succession::genesis_members(sp)
            .into_iter()
            .map(|(w, _)| w)
            .filter(|w| *w != me)
            .collect()
    }

    /// After this person's recovery, what to ask `identity` for that is
    /// not open here: their relationship, as the account records it, and
    /// the spaces this person offered them in it, by its own offers. Each
    /// is taken only in answer; what `identity` gives of it is up to them
    /// ([`Core::recovered_owns`]).
    pub fn own_unheld_with(&self, identity: &[u8; 32]) -> Vec<SpaceId> {
        let Some(c) = self
            .contacts()
            .into_iter()
            .find(|c| c.identity == *identity && !c.refused && c.recovery_of.is_none())
        else {
            return Vec::new();
        };
        let open = |s: &SpaceId| self.spaces.get(s).is_some_and(|h| h.space.is_some());
        let mut out = Vec::new();
        if !open(&c.space) {
            out.push(c.space);
        }
        let me = self.me();
        if let Some(rel) = self.spaces.get(&c.space).and_then(|h| h.space.as_ref()) {
            for o in cardinal_space::group::offers(rel.state()) {
                if Some(o.from) == me && !open(&o.space) && !out.contains(&o.space) {
                    out.push(o.space);
                }
            }
        }
        out
    }

    /// Whether `identity`'s log, as held here, has this device in it.
    pub fn has_device(&self, identity: &[u8; 32], key: &[u8; 32], link: &[u8; 32]) -> bool {
        let Some(other) = self.others.get(identity) else {
            return false;
        };
        let state = other.log.state();
        let mut keys = state.keys.values();
        !state.frozen
            && keys
                .any(|k| k.key == *key && k.link_key.as_ref().is_some_and(|l| l.x25519() == link))
    }

    /// What a session with a contact may reconcile: this person's log and
    /// theirs, then the spaces they share (`spaces.md#holding-a-space`).
    pub fn labels_with(&self, identity: &[u8; 32]) -> Vec<[u8; 32]> {
        let mut v: Vec<[u8; 32]> = self.identity_label().into_iter().collect();
        // copies held for one or the other (D80)
        for l in self
            .held_given(identity)
            .into_iter()
            .chain(self.held_taken(identity))
        {
            if !v.contains(&l) {
                v.push(l);
            }
        }
        v.push(identity_log_label(identity));
        v.extend(self.spaces.keys().filter(|l| self.shares(identity, l)));
        // after this person's recovery, what they started that falls here
        // and names `identity`, for the keep of it they may hold
        let fallen: Vec<[u8; 32]> = self
            .spaces
            .keys()
            .filter(|l| !v.contains(l) && self.own_fallen_with(l).contains(identity))
            .copied()
            .collect();
        v.extend(fallen);
        // An offered space not open here yet, to fetch from them.
        for o in self.offers_from(identity) {
            if !v.contains(&o.space) && self.offered_here(identity, &o.space) {
                v.push(o.space);
            }
        }
        // The other members' logs, for what they write to be judged; and
        // with a group only offered, the logs of everyone it names.
        for m in self
            .members_shared_with(identity)
            .into_iter()
            .chain(self.offer_logs(identity))
        {
            let l = identity_log_label(&m);
            if !v.contains(&l) {
                v.push(l);
            }
        }
        v
    }

    /// The logs of those whose devices may reach this one. The others are
    /// kept too, to judge what they write, but this device does not answer
    /// them (`contact.md#who-a-person-knows`).
    pub fn connectable_states(&self) -> Vec<Arc<cardinal_identity::IdentityState>> {
        self.contacts()
            .iter()
            .filter(|c| c.connects())
            .filter_map(|c| self.others.get(&c.identity))
            .map(|o| o.log.state())
            .collect()
    }

    /// Evaluates every identity log held, each with the others at hand.
    fn read_logs(&mut self) {
        let Some(ident) = self.identity.as_ref() else {
            self.logs.clear();
            return;
        };
        let mut logs = vec![&ident.log];
        logs.extend(self.others.values().map(|o| &o.log));
        let states = cardinal_identity::log::evaluate_together(&logs);
        self.logs = states.into_iter().map(Arc::new).collect();
    }

    /// After something was written or arrived in a space, or an identity
    /// log changed: the keys of the members a new epoch would be wrapped
    /// for, and whether one is due because of them. It is wrapped for every
    /// member but this one who has not left, and whom this device does not
    /// know to be frozen (`spaces.md#distribution`).
    fn settle(&mut self, space: &SpaceId) {
        self.reload_unsaved(space);
        self.note_arrivals(space);
        self.judge_kept_yes(space);
        let Some(ident) = self.identity.as_ref() else {
            return;
        };
        let Some(h) = self.spaces.get_mut(space) else {
            return;
        };
        let Some(sp) = h.space.as_ref() else {
            return;
        };
        let state = |who: &[u8; 32]| self.logs.iter().find(|st| st.identity == *who);
        h.member_keys = sp
            .validity()
            .identities()
            .iter()
            .filter(|who| **who != ident.id() && !sp.has_left(who))
            .filter_map(state)
            .filter(|st| !st.frozen)
            .filter_map(|st| Some(st.encryption_key.as_ref()?.public.clone()))
            .collect();
        // Since the epoch reached this device: a member's key changed, a
        // member left, or it learned that one is frozen.
        let now = Reached::now(sp, &self.logs);
        let mut changed = false;
        for key in sp.keyring().iter() {
            // An epoch with no record reaches this device now.
            let id = hex::encode(key.id());
            if let std::collections::btree_map::Entry::Vacant(e) = h.reached.entry(id) {
                e.insert(now.clone());
                changed = true;
            }
        }
        let current = sp.current_epoch().map(hex::encode);
        let by_record = match current.and_then(|id| h.reached.get_mut(&id)) {
            Some(record) => {
                // Someone added since the epoch started has the key they
                // had when this device first saw them with one: their
                // `add_member` gave them the epoch's. Anyone else the
                // record has no key for was a member when it started, and
                // may not have been wrapped for: this device did not hold
                // their identity log yet, or a `leave` of theirs has since
                // stopped counting. The first key held for them is a
                // change.
                let since: Vec<String> = sp.added_since_epoch().iter().map(hex::encode).collect();
                let mut unkeyed = false;
                for (who, key) in &now.keys {
                    if record.keys.contains_key(who) {
                        continue;
                    }
                    if since.contains(who) {
                        record.keys.insert(who.clone(), key.clone());
                        changed = true;
                    } else {
                        unkeyed = true;
                    }
                }
                unkeyed || record.calls_for_a_new_epoch(&now)
            }
            None => false,
        };
        if changed {
            let saved = serde_json::to_vec(&h.reached)
                .map_err(std::io::Error::other)
                .and_then(|bytes| crate::paths::write_private(&h.reached_at, &bytes, 0o600));
            if let Err(e) = saved {
                tracing::warn!("space {}: keeping its epochs: {e}", short(space));
            }
        }
        // "A writer does not encrypt under an epoch started by a member it
        // would leave out."
        let out = |who: &[u8; 32]| sp.has_left(who) || state(who).is_some_and(|st| st.frozen);
        let theirs = |(_, who): (EntryId, [u8; 32])| who != ident.id() && out(&who);
        // Two reasons need no record, and are the same on every device
        // that holds the same entries.
        let by_entries = sp.left_since_epoch() || sp.added_beside_epoch();
        h.leave_out = by_record || by_entries || sp.epoch_started_by().is_some_and(theirs);
    }

    /// A space that took something in memory and could not save it is read
    /// again from what the device holds, so that nothing written next
    /// builds on an entry that is nowhere. If it cannot be read either it
    /// stays as it is, and this is tried again.
    fn reload_unsaved(&mut self, space: &SpaceId) {
        let Some(was) = self.spaces.get(space).filter(|h| h.unsaved) else {
            return;
        };
        let Some(ident) = self.identity.as_ref() else {
            return;
        };
        let version = was.version + 1;
        match Holder::open(&self.paths, *space, &ident.key_refs(), &self.logs) {
            Ok(mut held) => {
                held.version = version;
                self.spaces.insert(*space, held);
            }
            Err(e) => tracing::error!(
                "space {}: an entry could not be saved, and the space could not be read \
                 again: {e:#}",
                short(space)
            ),
        }
    }

    /// After an identity log changed: every space judges again the entries
    /// of the authors whose keys count differently now, and what rests on
    /// them. Nothing else in a space is looked at.
    fn settle_all(&mut self) {
        self.read_logs();
        self.judge_all();
    }

    /// Gives every space the identity logs as they are read now.
    fn judge_all(&mut self) {
        let spaces: Vec<SpaceId> = self.spaces.keys().copied().collect();
        for space in &spaces {
            if let Some(h) = self.spaces.get_mut(space) {
                if let Some(sp) = h.space.as_mut() {
                    sp.set_identities(self.logs.iter().cloned());
                    h.version += 1;
                }
            }
            self.settle(space);
        }
    }

    /// Creates a relationship space with `other`, whose log this device must
    /// hold: a genesis wrapped for both (`contact.md#accepting`). Returns its
    /// id and the sealed genesis.
    pub fn create_relationship(&mut self, other: &[u8; 32]) -> anyhow::Result<(SpaceId, Vec<u8>)> {
        let ident = self
            .identity
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("this device has no identity yet"))?;
        let theirs = self
            .others
            .get(other)
            .and_then(|o| o.log.state().encryption_key.clone())
            .ok_or_else(|| anyhow::anyhow!("their identity log has no encryption key"))?;
        let mine = ident
            .enc
            .first()
            .ok_or_else(|| anyhow::anyhow!("no encryption key"))?
            .public_key()
            .clone();
        let (space, sealed) = Space::create_with(
            cardinal_space::Profile::RELATIONSHIP,
            &ident.log,
            &self.keys.device.signing,
            &[&mine, &theirs.public],
            cardinal_space::relationship::genesis_ops(ident.id(), *other),
            Some(now_ms()),
        )?;
        let id = space.id();
        let bytes = sealed.encode();
        self.ingest_space(id, std::slice::from_ref(&bytes))?;
        Ok((id, bytes))
    }

    /// The current encryption key of an identity whose log this device holds.
    pub fn encryption_key_of(&self, who: &[u8; 32]) -> anyhow::Result<HybridPublicKey> {
        let other = self.others.get(who);
        let key = other.and_then(|o| o.log.state().encryption_key.clone());
        Ok(key
            .ok_or_else(|| anyhow::anyhow!("their identity log has no encryption key"))?
            .public)
    }

    /// Makes a group of this person, as its owner, and `members`, each with
    /// the name the others see (`profiles.md#group`). Returns its id.
    pub fn create_group(
        &mut self,
        name: &str,
        me_as: &str,
        members: &[([u8; 32], String)],
    ) -> anyhow::Result<SpaceId> {
        self.create_group_with(name, me_as, members, false)
    }

    /// [`Core::create_group`], and with `for_call` one made for a call (its
    /// genesis creates the conversation node with field 3 true).
    pub fn create_group_with(
        &mut self,
        name: &str,
        me_as: &str,
        members: &[([u8; 32], String)],
        for_call: bool,
    ) -> anyhow::Result<SpaceId> {
        use cardinal_space::group;
        let ident = self
            .identity
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("this device has no identity yet"))?;
        let mine = ident
            .enc
            .first()
            .ok_or_else(|| anyhow::anyhow!("no encryption key"))?
            .public_key()
            .clone();
        let mut keys = vec![mine];
        let mut ops = group::genesis_ops_for(ident.id(), name, for_call);
        for (who, _) in members {
            keys.push(self.encryption_key_of(who)?);
            ops.push(SpaceOp::add_member(*who, group::WRITER));
        }
        ops.push(group::create_member(&ident.id(), me_as, true));
        for (who, shown) in members {
            ops.push(group::create_member(who, shown, true));
        }
        let refs: Vec<&HybridPublicKey> = keys.iter().collect();
        let (space, sealed) = Space::create_with(
            group::GROUP,
            &ident.log,
            &self.keys.device.signing,
            &refs,
            ops,
            Some(now_ms()),
        )?;
        let id = space.id();
        self.ingest_space(id, &[sealed.encode()])?;
        Ok(id)
    }

    /// Adds `members` to a group, each with the name the others see.
    /// Returns the sealed bytes.
    pub fn add_to_group(
        &mut self,
        space: &SpaceId,
        members: &[([u8; 32], String)],
    ) -> anyhow::Result<Vec<u8>> {
        let mut added = Vec::new();
        for (who, _) in members {
            added.push((*who, self.encryption_key_of(who)?));
        }
        let ops = members
            .iter()
            .map(|(who, shown)| cardinal_space::group::create_member(who, shown, true))
            .collect();
        let ident = self
            .identity
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("this device has no identity yet"))?;
        let h = self
            .spaces
            .get_mut(space)
            .ok_or_else(|| anyhow::anyhow!("space not held"))?;
        let bytes = h.add_members(
            ident,
            &self.keys,
            &added,
            cardinal_space::group::WRITER,
            ops,
        )?;
        self.settle(space);
        Ok(bytes)
    }

    /// Makes a space of an application, `profile` the name of its root,
    /// with this person as its owner and `ops` in its genesis besides
    /// (`profiles.md#applications-normative`). Returns its id.
    pub fn create_app_space(
        &mut self,
        profile: [u8; 32],
        ops: Vec<SpaceOp>,
    ) -> anyhow::Result<SpaceId> {
        let ident = self
            .identity
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("this device has no identity yet"))?;
        let mine = ident
            .enc
            .first()
            .ok_or_else(|| anyhow::anyhow!("no encryption key"))?
            .public_key()
            .clone();
        let mut all = vec![SpaceOp::add_member(
            ident.id(),
            cardinal_space::group::OWNER,
        )];
        all.extend(ops);
        let (space, sealed) = Space::create_with(
            cardinal_space::Profile::Named(profile),
            &ident.log,
            &self.keys.device.signing,
            &[&mine],
            all,
            Some(now_ms()),
        )?;
        let id = space.id();
        self.ingest_space(id, &[sealed.encode()])?;
        Ok(id)
    }

    /// Adds `who` to a space as `role`. Returns the sealed bytes.
    pub fn add_to_space(
        &mut self,
        space: &SpaceId,
        who: &[[u8; 32]],
        role: u64,
    ) -> anyhow::Result<Vec<u8>> {
        let mut added = Vec::new();
        for w in who {
            added.push((*w, self.encryption_key_of(w)?));
        }
        let ident = self
            .identity
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("this device has no identity yet"))?;
        let h = self
            .spaces
            .get_mut(space)
            .ok_or_else(|| anyhow::anyhow!("space not held"))?;
        let bytes = h.add_members(ident, &self.keys, &added, role, Vec::new())?;
        self.settle(space);
        Ok(bytes)
    }

    /// The spaces offered to this person by `identity`, in the relationship
    /// space with them, that they have not declined (`spaces.md#holding-a-space`).
    pub fn offers_from(&self, identity: &[u8; 32]) -> Vec<cardinal_space::group::Offer> {
        let contacts = self.contacts();
        let Some(c) = contacts.iter().find(|c| c.identity == *identity) else {
            return Vec::new();
        };
        let Some(open) = self.spaces.get(&c.space).and_then(|h| h.space.as_ref()) else {
            return Vec::new();
        };
        let declined = self.declined();
        cardinal_space::group::offers(open.state())
            .into_iter()
            .filter(|o| o.from == *identity && !declined.contains(&o.space))
            .collect()
    }

    /// The groups whose content a contact may fetch from here: those the
    /// two are both in. This person is in a group once they have accepted
    /// it; one they were only offered serves nothing, since whoever made
    /// it chose what it names.
    pub fn groups_shared_with(&self, who: &[u8; 32]) -> Vec<SpaceId> {
        let me = self.me();
        let theirs = |s: &Space| {
            s.profile() == cardinal_space::group::GROUP
                && s.role_of(who).is_some()
                && !s.has_left(who)
        };
        let held = self.spaces.iter();
        let groups = held.filter(|(id, h)| {
            h.space.as_ref().is_some_and(theirs) && me.is_some() && self.is_joined(id)
        });
        groups.map(|(id, _)| *id).collect()
    }

    /// The spaces this person said no to, and each held here that they
    /// have not joined and that succeeds one they said no to: an offer
    /// declined is not made again by a succession of it.
    pub fn declined(&self) -> Vec<SpaceId> {
        let said = self.declined_by_hand();
        let mut out = said.clone();
        for id in self.spaces.keys() {
            let succeeds_one = || self.chain(id).iter().any(|s| said.contains(s));
            if !out.contains(id) && succeeds_one() && !self.is_joined(id) {
                out.push(*id);
            }
        }
        out
    }

    /// Whether this person said no to `space`, or to a space it succeeds,
    /// and has not joined it.
    pub fn is_declined(&self, space: &SpaceId) -> bool {
        let said = self.declined_by_hand();
        self.chain(space).iter().any(|s| said.contains(s)) && !self.is_joined(space)
    }

    /// The spaces the account says this person said no to.
    fn declined_by_hand(&self) -> Vec<SpaceId> {
        let Some(acc) = self.account().and_then(|a| a.space.as_ref()) else {
            return Vec::new();
        };
        account::spaces(acc.state())
            .into_iter()
            .filter(|s| s.declined)
            .map(|s| s.space)
            .collect()
    }

    /// The members of the spaces this device holds that are shared with
    /// `identity`, other than the two of them: whose logs a member device
    /// reconciles with whoever it is connected to (`spaces.md#holding-a-space`).
    pub fn members_shared_with(&self, identity: &[u8; 32]) -> Vec<[u8; 32]> {
        let me = self.identity.as_ref().map(|i| i.id());
        let mut out: Vec<[u8; 32]> = Vec::new();
        for h in self.spaces.values() {
            let Some(sp) = h.space.as_ref() else {
                continue;
            };
            if sp.role_of(identity).is_none() || sp.has_left(identity) {
                continue;
            }
            for m in sp.validity().identities() {
                if m != *identity && Some(m) != me && !out.contains(&m) {
                    out.push(m);
                }
            }
        }
        out
    }

    /// The identities whose logs go between this person and `contact` with
    /// a group only offered (`spaces.md#holding-a-space`,
    /// `profiles.md#group`): everyone the entries name of each group
    /// `contact` offered this person, held here, and not joined or declined;
    /// and of each group held here that this person offered `contact`. Not
    /// the two of them, and nothing of any other space.
    pub fn offer_logs(&self, contact: &[u8; 32]) -> Vec<[u8; 32]> {
        let Some(me) = self.me() else {
            return Vec::new();
        };
        let contacts = self.contacts();
        let Some(c) = contacts
            .iter()
            .find(|c| c.identity == *contact && !c.refused && c.recovery_of.is_none())
        else {
            return Vec::new();
        };
        let Some(rel) = self.spaces.get(&c.space).and_then(|h| h.space.as_ref()) else {
            return Vec::new();
        };
        let declined = self.declined();
        let mut groups: Vec<SpaceId> = Vec::new();
        for o in cardinal_space::group::offers(rel.state()) {
            let taking = o.from == *contact;
            if !(taking || o.from == me) || declined.contains(&o.space) {
                continue;
            }
            // an offer of a group is an offer of the group that succeeds it
            for g in [o.space, self.current(&o.space)] {
                if taking && self.is_joined(&g) {
                    continue;
                }
                if !groups.contains(&g) {
                    groups.push(g);
                }
            }
        }
        let mut out: Vec<[u8; 32]> = Vec::new();
        for g in groups {
            let Some(sp) = self.spaces.get(&g).and_then(|h| h.space.as_ref()) else {
                continue;
            };
            if sp.profile() != cardinal_space::group::GROUP {
                continue;
            }
            for w in sp.named_identities() {
                if w != me && w != *contact && !out.contains(&w) {
                    out.push(w);
                }
            }
        }
        out
    }

    /// Takes a relationship space with `inviter` from its sealed genesis.
    /// Returns its id. Anyone can seal a genesis to a public key, so what
    /// it is has to be read off it first: taken unread, it could stand in for
    /// the account space, or open a space this person already has.
    pub fn accept_relationship(
        &mut self,
        genesis: &[u8],
        inviter: &[u8; 32],
    ) -> anyhow::Result<SpaceId> {
        self.check_relationship(genesis, inviter, false)
            .map(|t| t.space)
    }

    /// Takes a relationship space with `other` from its sealed genesis, as
    /// a side with no contact record for them does when an invitation
    /// reaches them (`contact.md#reaching-a-contact-again`): checked as a
    /// new one is, but made by either of the two, and perhaps held already,
    /// since it may be the space the other side's record names.
    pub fn take_relationship_back(
        &mut self,
        genesis: &[u8],
        other: &[u8; 32],
    ) -> anyhow::Result<TakenBack> {
        self.check_relationship(genesis, other, true)
    }

    /// The space a sealed genesis begins, if this device can open it.
    pub fn space_of_genesis(&self, genesis: &[u8]) -> Option<SpaceId> {
        let ident = self.identity.as_ref()?;
        let sealed = SealedEntry::decode(genesis).ok()?;
        let space = Space::open_genesis(&sealed, &ident.key_refs(), None).ok()?;
        Some(space.id())
    }

    /// Forgets a space this device made and nobody took up: the
    /// relationship space an inviter made for someone who, it turned out,
    /// has this person as a contact (`contact.md#reaching-a-contact-again`).
    pub fn forget_space(&mut self, label: &SpaceId) {
        self.synced.remove(label);
        if self.spaces.remove(label).is_some() {
            let dir = Holder::dir(&self.paths, label);
            if let Err(e) = std::fs::remove_dir_all(&dir) {
                tracing::warn!("cannot remove {}: {e}", dir.display());
            }
        }
    }

    fn check_relationship(
        &mut self,
        genesis: &[u8],
        other: &[u8; 32],
        back: bool,
    ) -> anyhow::Result<TakenBack> {
        let ident = self
            .identity
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("this device has no identity yet"))?;
        let their_log = &self
            .others
            .get(other)
            .ok_or_else(|| anyhow::anyhow!("their identity log is not here"))?
            .log;
        let sealed = SealedEntry::decode(genesis)?;
        let mut space = Space::open_genesis(&sealed, &ident.key_refs(), None)?;
        let id = space.id();
        space.set_identities([ident.log.state(), their_log.state()]);
        // What the invitee must check before keeping it
        // (`contact.md#accepting`): a genesis that is valid by the
        // inviter's log, with the relationship profile and exactly two
        // `add_member` ops, one naming each of these two identities as a
        // writer; and a space it does not already hold. One taken back
        // (`#reaching-a-contact-again`) is valid by its author's log,
        // either of the two, and may be held already.
        use cardinal_space::entry::WRITER;
        use cardinal_space::SpaceOpBody;
        let genesis_entry = space.entry(&id);
        let ops = genesis_entry.map_or(&[][..], |e| e.ops());
        let mut adds: Vec<([u8; 32], u64)> = ops
            .iter()
            .filter_map(|op| match op.body() {
                SpaceOpBody::AddMember { identity, role, .. } => Some((*identity, *role)),
                _ => None,
            })
            .collect();
        adds.sort();
        let mut the_two = [(ident.id(), WRITER), (*other, WRITER)];
        the_two.sort();
        let held = self.spaces.contains_key(&id);
        let ours = space.creator() == ident.id();
        let author_ok = space.creator() == *other || (back && ours);
        anyhow::ensure!(
            space.validity().is_valid(&id)
                && author_ok
                && space.profile() == cardinal_space::Profile::RELATIONSHIP
                && adds == the_two
                && (back || !held),
            "that is not a space between the two of you"
        );
        if !held {
            self.ingest_space(id, &[genesis.to_vec()])?;
        }
        Ok(TakenBack {
            space: id,
            held,
            ours,
        })
    }

    fn build_identity(
        file: AppendLog,
        records: Vec<(Loc, Vec<u8>)>,
        keys: &Keys,
    ) -> anyhow::Result<Identity> {
        let mut entries = Vec::new();
        let mut locs = HashMap::new();
        for (loc, b) in records {
            let e = IdentityEntry::decode(&b)?;
            locs.insert(e.id(), loc);
            entries.push(e);
        }
        // The first genesis is this identity's: guardians' logs held under
        // its label come after it.
        let gi = entries
            .iter()
            .position(|e| e.is_genesis())
            .ok_or_else(|| anyhow::anyhow!("the identity log has no genesis entry"))?;
        let g = entries.remove(gi);
        let mut log = IdentityLog::from_genesis(g)?;
        for e in entries {
            let _ = log.insert_any(e);
        }
        // already stored
        let _ = log.take_attached();
        let mut set = MemSet::new();
        for id in locs.keys() {
            set.insert(*id);
        }
        let mut id = Identity {
            log,
            enc: Vec::new(),
            file,
            locs,
            set,
        };
        id.refresh_keys(keys);
        Ok(id)
    }

    /// Paths.
    pub fn paths(&self) -> &Paths {
        &self.paths
    }

    /// Opens or creates the holder of a space.
    pub fn open_space(&mut self, id: SpaceId) -> anyhow::Result<&mut Holder> {
        if !self.spaces.contains_key(&id) {
            let ident = self
                .identity
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("no identity"))?;
            let h = Holder::open(&self.paths, id, &ident.key_refs(), &self.logs)?;
            self.spaces.insert(id, h);
        }
        Ok(self.spaces.get_mut(&id).expect("inserted"))
    }

    /// After the identity log changed (received or written here): reopen
    /// the encryption keys, and have every space judge again what this
    /// identity signed.
    pub fn identity_updated(&mut self) {
        let Some(ident) = self.identity.as_mut() else {
            return;
        };
        ident.refresh_keys(&self.keys);
        let keys: Vec<HybridKeyPair> = ident
            .enc
            .iter()
            .map(|k| HybridKeyPair::from_secret_bytes(&k.secret_bytes()))
            .collect();
        let refs: Vec<&HybridKeyPair> = keys.iter().collect();
        self.read_logs();
        for h in self.spaces.values_mut() {
            if h.space.is_some() {
                // A rotation can arrive before the key it is wrapped for.
                h.open_pending(&refs);
                h.version += 1;
            } else {
                h.rebuild(Vec::new(), &refs, &self.logs);
            }
        }
        self.judge_all();
    }

    /// Installs an identity on a device that has none: one freshly created
    /// (`cardinal init`), or one this device was paired into or restored.
    /// This is where a store is made, so the format marker is written here,
    /// before anything else (`format.rs`).
    pub fn install_identity(&mut self, log_entries: &[Vec<u8>]) -> anyhow::Result<()> {
        crate::format::check(&self.paths)?;
        crate::format::write(&self.paths)?;
        {
            let (mut file, existing) = AppendLog::open(&self.paths.identity_log())?;
            if !existing.is_empty() {
                anyhow::bail!("this device already has an identity");
            }
            let refs: Vec<&[u8]> = log_entries.iter().map(|b| b.as_slice()).collect();
            file.append_many(&refs)?;
        }
        let (file, records) = AppendLog::open(&self.paths.identity_log())?;
        self.identity = Some(Self::build_identity(file, records, &self.keys)?);
        self.read_logs();
        Ok(())
    }

    /// The identity's sync label, if any.
    pub fn identity_label(&self) -> Option<[u8; 32]> {
        self.identity.as_ref().map(|i| i.label())
    }

    /// Whether `peer_x25519` is the link key of one of this person's
    /// devices in effect (not this one).
    pub fn is_own_device(&self, peer_x25519: &[u8; 32]) -> Option<KeyId> {
        let st = self.identity.as_ref()?.state();
        st.keys
            .values()
            .find(|k| k.link_key.as_ref().map(|l| l.x25519()) == Some(peer_x25519))
            .map(|k| k.key)
            .filter(|k| *k != self.keys.key())
    }

    /// The labels this device reconciles with its own devices: the
    /// identity log first, then every space.
    pub fn labels(&self) -> Vec<[u8; 32]> {
        let mut v = Vec::new();
        if let Some(l) = self.identity_label() {
            v.push(l);
            v.extend(
                self.contacts()
                    .iter()
                    .map(|c| identity_log_label(&c.identity)),
            );
            let me = self.identity.as_ref().map(|i| i.id());
            let members = self
                .spaces
                .values()
                .filter_map(|h| h.space.as_ref())
                .flat_map(|s| s.validity().members.iter().map(|m| m.identity));
            for m in members.filter(|m| Some(*m) != me) {
                let l = identity_log_label(&m);
                if !v.contains(&l) {
                    v.push(l);
                }
            }
            v.extend(self.spaces.keys().copied());
        }
        v
    }

    fn other(&self, label: &[u8; 32]) -> Option<&OtherLog> {
        self.others
            .values()
            .find(|o| identity_log_label(&o.log.id()) == *label)
    }

    /// The set behind a label, cloned (empty if not held).
    pub fn set(&self, label: &[u8; 32]) -> MemSet {
        if Some(*label) == self.identity_label() {
            return self.identity.as_ref().expect("identity").set.clone();
        }
        if let Some(o) = self.other(label) {
            return o.set.clone();
        }
        self.spaces
            .get(label)
            .map(|h| h.set.clone())
            .unwrap_or_default()
    }

    /// One object of a set.
    pub fn get(&self, label: &[u8; 32], id: &[u8; 32]) -> Option<Vec<u8>> {
        if Some(*label) == self.identity_label() {
            return self.identity.as_ref()?.get(id);
        }
        if let Some(o) = self.other(label) {
            return o.get(id);
        }
        self.spaces.get(label)?.get(id)
    }

    /// Whether a set holds an id.
    pub fn has(&self, label: &[u8; 32], id: &[u8; 32]) -> bool {
        if Some(*label) == self.identity_label() {
            return self
                .identity
                .as_ref()
                .is_some_and(|i| i.set.contains_id(id));
        }
        if let Some(o) = self.other(label) {
            return o.set.contains_id(id);
        }
        self.spaces
            .get(label)
            .is_some_and(|h| h.set.contains_id(id))
    }

    /// Whether objects of a set wait for parents this device lacks.
    pub fn is_waiting(&self, label: &[u8; 32]) -> bool {
        if Some(*label) == self.identity_label() {
            return self.identity.as_ref().is_some_and(|i| i.log.is_waiting());
        }
        if let Some(o) = self.other(label) {
            return o.log.is_waiting();
        }
        self.spaces.get(label).is_some_and(|h| h.is_waiting())
    }

    /// The latest objects of a set, as a `heads` notice names them.
    pub fn heads(&self, label: &[u8; 32]) -> Vec<[u8; 32]> {
        if Some(*label) == self.identity_label() {
            return self
                .identity
                .as_ref()
                .map(|i| i.log.all_heads())
                .unwrap_or_default();
        }
        if let Some(o) = self.other(label) {
            return o.log.all_heads();
        }
        self.spaces
            .get(label)
            .map(|h| h.head_ids())
            .unwrap_or_default()
    }

    /// Adds identity entries. Before this device belongs to an identity,
    /// entries of `expected` (the identity of the device it paired with)
    /// are collected until they include an `add_key` of this device.
    pub fn ingest_identity(
        &mut self,
        objects: &[Vec<u8>],
        expected: Option<[u8; 32]>,
    ) -> anyhow::Result<IdentityChange> {
        if let Some(ident) = self.identity.as_mut() {
            let changed = ident.ingest(objects)?;
            if changed {
                self.identity_updated();
            }
            return Ok(IdentityChange {
                changed,
                joined: false,
            });
        }
        let Some(expected) = expected else {
            return Ok(IdentityChange::default());
        };
        self.joining.extend(objects.iter().cloned());
        let Some(log) = self.joining_log(&expected) else {
            return Ok(IdentityChange::default());
        };
        if !log.state().keys.contains_key(&self.keys.key()) {
            return Ok(IdentityChange::default());
        }
        let bytes = log_bytes(&log);
        self.install_identity(&bytes)?;
        self.joining.clear();
        let ident = self.identity.as_ref().expect("installed");
        let power = match ident.state().power(&self.keys.key()) {
            Some(cardinal_identity::Power::Admin) => "an admin device",
            Some(cardinal_identity::Power::Root) => "its root",
            _ => "a device",
        };
        tracing::info!("joined identity {} as {power}", short(&ident.id()));
        Ok(IdentityChange {
            changed: true,
            joined: true,
        })
    }

    /// The log of `identity` collected while joining it, with the
    /// guardians' logs that came under its label.
    pub fn joining_log(&self, identity: &[u8; 32]) -> Option<IdentityLog> {
        let entries: Vec<IdentityEntry> = self
            .joining
            .iter()
            .filter_map(|b| IdentityEntry::decode(b).ok())
            .collect();
        let g = entries
            .iter()
            .find(|e| e.is_genesis() && e.id() == *identity)?;
        let mut log = IdentityLog::from_genesis(g.clone()).ok()?;
        for e in &entries {
            if e.id() != *identity {
                let _ = log.insert_any(e.clone());
            }
        }
        Some(log)
    }

    /// Restoring (`hosts.md#restore`): the entry that adds this device, as
    /// an admin device, to the log of `identity` collected from a host,
    /// signed by the root key from the words. Returns it and its id.
    pub fn add_restoring_device(
        &self,
        identity: &[u8; 32],
        phrase: &cardinal_crypto::RecoveryPhrase,
    ) -> anyhow::Result<(Vec<u8>, [u8; 32])> {
        let mut log = self
            .joining_log(identity)
            .ok_or_else(|| anyhow::anyhow!("that device did not send the identity log"))?;
        let root = phrase.root_signing_key();
        if log.state().power(&root.public_key()) != Some(cardinal_identity::Power::Root) {
            anyhow::bail!("these recovery words are not in that device's identity log");
        }
        let enc = log.open_with_phrase(phrase)?;
        let request = self
            .keys
            .device
            .request(identity, cardinal_identity::Power::Admin);
        let entry = log.add_key(&root, &request, Some(&enc))?;
        Ok((entry.encode(), entry.id()))
    }

    /// Adds sealed entries of a space, creating the holder if needed.
    pub fn ingest_space(
        &mut self,
        space: SpaceId,
        objects: &[Vec<u8>],
    ) -> anyhow::Result<Ingested> {
        let ident = self
            .identity
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("no identity"))?;
        let keys: Vec<HybridKeyPair> = ident
            .enc
            .iter()
            .map(|k| HybridKeyPair::from_secret_bytes(&k.secret_bytes()))
            .collect();
        let refs: Vec<&HybridKeyPair> = keys.iter().collect();
        self.open_space(space)?;
        let h = self.spaces.get_mut(&space).expect("open");
        let out = h.ingest(objects, &refs, &self.logs);
        self.settle(&space);
        out
    }

    /// Makes this device a light holder of `space`, or one again from a
    /// new checkpoint (`state.md#light-holders`). Returns the entries
    /// written, to push.
    pub fn go_light(&mut self, space: &SpaceId) -> anyhow::Result<Vec<Vec<u8>>> {
        let ident = self
            .identity
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("this device has no identity yet"))?;
        let h = self
            .spaces
            .get_mut(space)
            .ok_or_else(|| anyhow::anyhow!("space not held"))?;
        let written = h.go_light(ident, &self.keys);
        self.settle(space);
        written
    }

    /// Starts fetching back the whole history of a space this device is a
    /// light holder of. Says whether it is fetching.
    pub fn fetch_whole(&mut self, space: &SpaceId) -> bool {
        let Some(h) = self.spaces.get_mut(space) else {
            return false;
        };
        h.fetch_whole();
        h.fetching
    }

    /// Writes ops to a space. Returns the entries written.
    pub fn write(
        &mut self,
        space: &SpaceId,
        ops: Vec<SpaceOp>,
    ) -> anyhow::Result<Vec<(EntryId, Vec<u8>)>> {
        let ident = self
            .identity
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("this device has no identity yet"))?;
        let h = self
            .spaces
            .get_mut(space)
            .ok_or_else(|| anyhow::anyhow!("space not held"))?;
        let written = h.write(ident, &self.keys, ops);
        self.settle(space);
        written
    }

    /// Writes exactly one entry with `ops`.
    pub fn write_entry(
        &mut self,
        space: &SpaceId,
        ops: Vec<SpaceOp>,
    ) -> anyhow::Result<(EntryId, Vec<u8>)> {
        let ident = self
            .identity
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("this device has no identity yet"))?;
        let h = self
            .spaces
            .get_mut(space)
            .ok_or_else(|| anyhow::anyhow!("space not held"))?;
        let written = h.write_one(ident, &self.keys, ops);
        self.settle(space);
        written
    }

    /// The addresses a device of this person's that is their host gives,
    /// leaving out names.
    pub fn host_addresses(&self, device: &KeyId) -> Vec<std::net::SocketAddr> {
        self.own_hosts()
            .into_iter()
            .filter(|(_, signer)| signer == device)
            .flat_map(|(g, _)| g.endpoints)
            .filter_map(|e| e.socket_addr())
            .collect()
    }

    /// Where a contact's device that is one of their hosts listens, from the
    /// reach nodes they wrote: what a person with no host of their own stays
    /// in touch with (`hosts.md#staying-reachable`).
    pub fn contact_host_addresses(&self, device: &KeyId) -> Vec<std::net::SocketAddr> {
        for c in self.contacts() {
            let Some(o) = self.others.get(&c.identity) else {
                continue;
            };
            let st = o.log.state();
            let Some(link) = st.keys.get(device).and_then(|k| k.link_key.clone()) else {
                continue;
            };
            let reach = self.reach_of(&c.space, &c.identity);
            return reach
                .iter()
                .filter(|r| r.host == *link.x25519())
                .flat_map(|r| r.endpoints.iter().filter_map(|e| e.socket_addr()))
                .collect();
        }
        Vec::new()
    }

    /// Whether this device has heard that it was removed. A log this
    /// software cannot check (D112) says nothing either way.
    pub fn removed(&self) -> bool {
        self.identity.as_ref().is_some_and(|i| {
            let st = i.state();
            st.unknown_base.is_none() && st.power(&self.keys.key()).is_none()
        })
    }

    /// How many entries by the removed `key`, in all spaces, do not count.
    pub fn unwitnessed_by(&self, key: &KeyId) -> usize {
        self.spaces
            .values()
            .filter_map(|h| h.space.as_ref())
            .map(|s| s.unwitnessed_by(key))
            .sum()
    }

    /// The work of `key`, a device or admin key this person's log once
    /// named and has since removed, that nothing witnessed: in each space
    /// held, its own entries set aside, with the time each says it was
    /// written (`spaces.md#authors`). Other members' keys are not this
    /// person's to keep.
    pub fn unwitnessed_work(
        &self,
        key: &KeyId,
    ) -> anyhow::Result<Vec<(SpaceId, EntryId, Option<u64>)>> {
        let ident = self
            .identity
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("this device has no identity yet"))?;
        let me = ident.id();
        let named = ident.log.entries().any(|e| {
            e.ops().iter().any(|o| {
                matches!(o.body(), cardinal_identity::OpBody::AddKey { key: k, power, .. }
                    if k == key && *power < 3)
            })
        });
        anyhow::ensure!(named, "that is not one of your devices");
        anyhow::ensure!(
            ident.state().power(key).is_none(),
            "that device is still one of yours: its work counts as it is"
        );
        let mut out = Vec::new();
        for (id, h) in &self.spaces {
            let Some(space) = h.space.as_ref() else {
                continue;
            };
            for x in &space.validity().unwitnessed {
                let Some(e) = space.dag().get(x) else {
                    continue;
                };
                if e.signer() == *key && e.author() == me {
                    out.push((*id, *x, e.time()));
                }
            }
        }
        out.sort_by_key(|(s, x, t)| (*t, *s, *x));
        Ok(out)
    }

    /// Keeps the work of `key` that nothing witnessed, written up to
    /// `up_to` (milliseconds since the epoch, by the device's own clock;
    /// everything if `None`), in every space held: a `keep` op listing
    /// the latest of those entries, which covers the ones before them.
    /// What the person does not recognize, after the point they choose,
    /// stays set aside (`spaces.md#authors`). Its successions are left
    /// out, whenever written: a `succeed`, and a successor it started with
    /// everything in it, count only if a keep lists them, and after the
    /// removal none does, so they fall
    /// (`spaces.md#a-succession-by-a-device-that-is-later-removed`).
    /// Its `leave`s are kept whenever written, as [`Core::keep_leaves`]
    /// keeps them. Returns what was written, by space, and how many
    /// entries are kept.
    pub fn keep_work(
        &mut self,
        key: &KeyId,
        up_to: Option<u64>,
    ) -> anyhow::Result<(Written, usize)> {
        let work = self.unwitnessed_work(key)?;
        let mut by_space: BTreeMap<SpaceId, Vec<EntryId>> = BTreeMap::new();
        for (space, x, t) in work {
            let wanted = match (up_to, t) {
                (None, _) => true,
                _ if self.is_leave(&space, &x) => true,
                (Some(u), Some(t)) => t <= u,
                (Some(_), None) => false,
            };
            if wanted && !self.ends_or_begins(&space, &x, key) {
                by_space.entry(space).or_default().push(x);
            }
        }
        let ident = self.identity.as_ref().expect("checked");
        let mut written = Vec::new();
        let mut kept = 0;
        for (id, xs) in by_space {
            let h = self.spaces.get_mut(&id).expect("held");
            let dag = h.space.as_ref().expect("open").dag();
            // An entry kept keeps its ancestors, so a later one past the
            // point must not be listed: only the latest within it are.
            let mut latest: Vec<EntryId> = xs
                .iter()
                .filter(|x| !xs.iter().any(|y| y != *x && dag.is_ancestor(x, y)))
                .copied()
                .collect();
            latest.sort();
            kept += xs.len();
            let bytes = h.write_keeps(ident, &self.keys, vec![SpaceOp::keep(*key, &latest)])?;
            written.push((id, bytes));
        }
        let ids: Vec<SpaceId> = written.iter().map(|(id, _)| *id).collect();
        for id in ids {
            self.settle(&id);
        }
        Ok((written, kept))
    }

    /// Whether `x`, in `space`, holds a `leave`.
    fn is_leave(&self, space: &SpaceId, x: &EntryId) -> bool {
        let sp = self.spaces.get(space).and_then(|h| h.space.as_ref());
        sp.and_then(|sp| sp.dag().get(x)).is_some_and(|e| {
            e.ops()
                .iter()
                .any(|o| matches!(o.body(), cardinal_space::SpaceOpBody::Leave))
        })
    }

    /// Keeps, in every space held, each `leave` of this person's that one
    /// of `keys`, keys their log has removed, signed and that nothing
    /// witnessed: after a recovery that kept no old key, what the person
    /// left they left still, whenever they wrote it and however late the
    /// space comes (D81: their ordinary work comes back). Unkept, they
    /// would be in every group they left again, and served it. A `keep` of
    /// a leave keeps what that key wrote before it there too. Returns the
    /// entries written.
    pub fn keep_leaves(&mut self, keys: &[KeyId]) -> anyhow::Result<Written> {
        let ident = self
            .identity
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("this device has no identity yet"))?;
        let (me, st) = (ident.id(), ident.state());
        let keys: Vec<&KeyId> = keys.iter().filter(|k| st.power(k).is_none()).collect();
        let mut wanted: BTreeMap<SpaceId, BTreeMap<KeyId, Vec<EntryId>>> = BTreeMap::new();
        for (id, h) in &self.spaces {
            let Some(sp) = h.space.as_ref() else {
                continue;
            };
            for x in sp.leaves_of(&me) {
                if !sp.validity().unwitnessed.contains(x) {
                    continue;
                }
                let Some(e) = sp.dag().get(x) else { continue };
                if keys.contains(&&e.signer()) && !self.ends_or_begins(id, x, &e.signer()) {
                    let by_key = wanted.entry(*id).or_default();
                    by_key.entry(e.signer()).or_default().push(*x);
                }
            }
        }
        let mut written = Vec::new();
        for (id, by_key) in wanted {
            let h = self.spaces.get_mut(&id).expect("held");
            for (key, xs) in by_key {
                let dag = h.space.as_ref().expect("open").dag();
                let mut latest: Vec<EntryId> = xs
                    .iter()
                    .filter(|x| !xs.iter().any(|y| y != *x && dag.is_ancestor(x, y)))
                    .copied()
                    .collect();
                latest.sort();
                // one space that cannot take a keep holds up no other
                match h.write_keeps(ident, &self.keys, vec![SpaceOp::keep(key, &latest)]) {
                    Ok(bytes) => written.push((id, bytes)),
                    Err(e) => tracing::debug!("keeping a leave in {}: {e:#}", short(&id)),
                }
            }
        }
        let ids: Vec<SpaceId> = written.iter().map(|(id, _)| *id).collect();
        for id in ids {
            self.settle(&id);
        }
        Ok(written)
    }

    /// Keeps, on its person's word, a succession another of their devices
    /// made of `old` (`spaces.md#a-succession-by-a-device-that-is-later-removed`,
    /// "Kept when the person confirms it"): a `keep` of the `succeed` in
    /// `old`, on it, and a `keep` of the successor's genesis there, each
    /// for the key that signed it. From then on the succession stands
    /// whatever becomes of that device, and after a recovery too, once the
    /// new device keeps this one's work. Nothing where this device made it,
    /// or where a keep of this person's already lists it. Software MUST
    /// NOT call this without its person. Returns the entries written.
    pub fn keep_succession(&mut self, old: &SpaceId) -> anyhow::Result<Written> {
        let sp = self.spaces.get(old).and_then(|h| h.space.as_ref());
        let sp = sp.ok_or_else(|| anyhow::anyhow!("that space is not open here"))?;
        let new = sp
            .successor()
            .ok_or_else(|| anyhow::anyhow!("nothing stands in its place"))?;
        self.keep_succession_to(old, &new)
    }

    /// [`Core::keep_succession`] of the move from `old` to `new` in
    /// particular: the person's `succeed` in `old` naming `new`, and the
    /// genesis of `new`.
    pub fn keep_succession_to(&mut self, old: &SpaceId, new: &SpaceId) -> anyhow::Result<Written> {
        let new = *new;
        let ident = self
            .identity
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("this device has no identity yet"))?;
        let (me, mine) = (ident.id(), self.keys.key());
        let sp = self.spaces.get(old).and_then(|h| h.space.as_ref());
        let sp = sp.ok_or_else(|| anyhow::anyhow!("that space is not open here"))?;
        let dag = sp.dag();
        let succeed = dag.log_order().iter().copied().find(|x| {
            dag.get(x).is_some_and(|e| {
                e.author() == me
                    && e.ops().iter().any(|o| {
                        matches!(o.body(), SpaceOpBody::Succeed { successor, .. } if *successor == new)
                    })
            })
        });
        let succeed =
            succeed.ok_or_else(|| anyhow::anyhow!("that succession is not this person's"))?;
        let mut wanted: Vec<(SpaceId, KeyId, EntryId)> = Vec::new();
        let signer = dag.get(&succeed).expect("found").signer();
        wanted.push((*old, signer, succeed));
        let theirs = self.spaces.get(&new).and_then(|h| h.space.as_ref());
        let theirs = theirs.ok_or_else(|| anyhow::anyhow!("its successor is not held here"))?;
        let g = theirs.dag().get(&new).map(|g| g.signer());
        let g = g.ok_or_else(|| anyhow::anyhow!("its successor's genesis is not here"))?;
        wanted.push((new, g, new));
        let mut written = Vec::new();
        for (space, key, x) in wanted {
            if key == mine || self.kept_by_me(&space, &key, &x) {
                continue;
            }
            let ident = self.identity.as_ref().expect("checked");
            let h = self.spaces.get_mut(&space).expect("held");
            let bytes = h.write_keeps(ident, &self.keys, vec![SpaceOp::keep(key, &[x])])?;
            written.push((space, bytes));
            self.settle(&space);
        }
        Ok(written)
    }

    /// The successions on the way to `id` that await this person's word
    /// (`spaces.md#a-succession-by-a-device-that-is-later-removed`, "Kept
    /// when the person confirms it"): each earlier space, nearest first,
    /// whose `succeed` naming the next one another device of this person's
    /// signed, where a `keep` of theirs does not yet list both it and the
    /// genesis of the space it names. Spaces not held here end the walk.
    pub fn successions_to_confirm(&self, id: &SpaceId) -> Vec<SpaceId> {
        self.moves_to_confirm(id)
            .into_iter()
            .map(|(old, _)| old)
            .collect()
    }

    /// [`Core::successions_to_confirm`], each with the space it moved to on
    /// the way to `id`: `(old, to)`.
    pub fn moves_to_confirm(&self, id: &SpaceId) -> Vec<(SpaceId, SpaceId)> {
        let (Some(me), mine) = (self.me(), self.keys.key()) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let mut cur = *id;
        // a chain this long is not one a person made by hand
        for _ in 0..64 {
            let Some(sp) = self.spaces.get(&cur).and_then(|h| h.space.as_ref()) else {
                break;
            };
            let Some(old) = sp.succeeds() else { break };
            let Some(o) = self.spaces.get(&old).and_then(|h| h.space.as_ref()) else {
                break;
            };
            let dag = o.dag();
            let succeed = dag.log_order().iter().copied().find(|x| {
                dag.get(x).is_some_and(|e| {
                    e.author() == me
                        && e.ops().iter().any(|op| {
                            matches!(op.body(), SpaceOpBody::Succeed { successor, .. } if *successor == cur)
                        })
                })
            });
            let signer = succeed.and_then(|x| dag.get(&x)).map(|e| e.signer());
            let genesis = sp.dag().get(&cur).map(|g| g.signer());
            if let (Some(x), Some(k), Some(g)) = (succeed, signer, genesis) {
                let open = |space: &SpaceId, key: &KeyId, e: &EntryId| {
                    *key != mine && !self.kept_by_me(space, key, e)
                };
                if open(&old, &k, &x) || open(&cur, &g, &cur) {
                    out.push((old, cur));
                }
            }
            if old == *id {
                break;
            }
            cur = old;
        }
        out
    }

    /// The person's OK to the moves on the way to `id` that they saw
    /// (`seen`, each by the earlier space it left): keeps each of them that
    /// still awaits their word ([`Core::keep_succession`]), and nothing
    /// else, so that a move that arrived after they looked is not kept on
    /// a word given before it. Clears the note of the move once nothing is
    /// left to confirm. Software MUST NOT call this without its person.
    ///
    /// A move named by the earlier space alone is the one on the way to
    /// `id` only where the person moved that space to one place: where
    /// their devices moved it to two, it is refused, and nothing is kept,
    /// for the window to name each by where it went too
    /// ([`Core::confirm_moves_to`]).
    pub fn confirm_moves(&mut self, id: &SpaceId, seen: &[SpaceId]) -> anyhow::Result<Written> {
        let waiting = self.moves_to_confirm(id);
        let mut pairs = Vec::new();
        for (old, to) in waiting.iter().filter(|(o, _)| seen.contains(o)) {
            anyhow::ensure!(
                self.moved_to(old).len() <= 1,
                "that group was moved to more than one place: say which move was seen by \
                 where it went too (to)"
            );
            pairs.push((*old, *to));
        }
        self.confirm_moves_to(id, &pairs)
    }

    /// [`Core::confirm_moves`] with each move the person saw named by the
    /// earlier space it left and the space it moved to, as `to_confirm`
    /// gives them: only a move on the way to `id` that is both is kept.
    pub fn confirm_moves_to(
        &mut self,
        id: &SpaceId,
        seen: &[(SpaceId, SpaceId)],
    ) -> anyhow::Result<Written> {
        let waiting = self.moves_to_confirm(id);
        let mut written = Vec::new();
        for (old, to) in waiting.iter().filter(|m| seen.contains(m)) {
            written.extend(self.keep_succession_to(old, to)?);
        }
        if waiting.iter().all(|m| seen.contains(m)) {
            self.moved_seen(id);
        }
        Ok(written)
    }

    /// Where this person's `succeed`s in `old` moved it, each once.
    fn moved_to(&self, old: &SpaceId) -> Vec<SpaceId> {
        let Some(me) = self.me() else {
            return Vec::new();
        };
        let Some(sp) = self.spaces.get(old).and_then(|h| h.space.as_ref()) else {
            return Vec::new();
        };
        let dag = sp.dag();
        let mut out: Vec<SpaceId> = Vec::new();
        for x in dag.log_order() {
            let Some(e) = dag.get(x).filter(|e| e.author() == me) else {
                continue;
            };
            for o in e.ops() {
                if let SpaceOpBody::Succeed { successor, .. } = o.body() {
                    if !out.contains(successor) {
                        out.push(*successor);
                    }
                }
            }
        }
        out
    }

    /// The name of the person's device that signed the genesis of `id`, a
    /// successor, where that is another device of theirs: who moved it.
    pub fn moved_by_device(&self, id: &SpaceId) -> Option<String> {
        let sp = self.spaces.get(id)?.space.as_ref()?;
        let g = sp.dag().get(id)?;
        if Some(g.author()) != self.me() || g.signer() == self.keys.key() {
            return None;
        }
        self.device_names()
            .get(&g.signer())
            .cloned()
            .filter(|n| !n.is_empty())
    }

    /// For a device being retired (`spaces.md#authors`, "Retired"): keeps
    /// each succession `key` made that nothing of this person's keeps yet,
    /// with the rest of its work ([`Core::keep_succession`]).
    pub fn keep_successions_of(&mut self, key: &KeyId) -> Written {
        let me = self.me();
        let mine: Vec<SpaceId> = self
            .spaces
            .iter()
            .filter_map(|(id, h)| {
                let sp = h.space.as_ref()?;
                let new = sp.successor()?;
                let dag = sp.dag();
                let by = dag.log_order().iter().any(|x| {
                    dag.get(x).is_some_and(|e| {
                        Some(e.author()) == me
                            && e.signer() == *key
                            && e.ops().iter().any(|o| {
                                matches!(o.body(), SpaceOpBody::Succeed { successor, .. } if *successor == new)
                            })
                    })
                });
                by.then_some(*id)
            })
            .collect();
        let mut written = Vec::new();
        for old in mine {
            match self.keep_succession(&old) {
                Ok(w) => written.extend(w),
                Err(e) => tracing::warn!("keeping a succession of {}: {e:#}", short(&old)),
            }
        }
        written
    }

    /// Whether an entry this device signed in `space` holds a `keep` for
    /// `key` that lists `x`.
    fn kept_by_me_now(&self, space: &SpaceId, key: &KeyId, x: &EntryId) -> bool {
        let mine = self.keys.key();
        let Some(sp) = self.spaces.get(space).and_then(|h| h.space.as_ref()) else {
            return false;
        };
        let dag = sp.dag();
        dag.log_order().iter().any(|y| {
            dag.get(y).is_some_and(|e| {
                e.signer() == mine
                    && e.ops().iter().any(|o| {
                        matches!(o.body(), SpaceOpBody::Keep { key: k, entries } if k == key && entries.contains(x))
                    })
            })
        })
    }

    /// Whether an entry of this person's in `space` holds a `keep` for
    /// `key` that lists `x`.
    fn kept_by_me(&self, space: &SpaceId, key: &KeyId, x: &EntryId) -> bool {
        let me = self.me();
        let Some(sp) = self.spaces.get(space).and_then(|h| h.space.as_ref()) else {
            return false;
        };
        let dag = sp.dag();
        dag.log_order().iter().any(|y| {
            dag.get(y).is_some_and(|e| {
                Some(e.author()) == me
                    && e.ops().iter().any(|o| {
                        matches!(o.body(), SpaceOpBody::Keep { key: k, entries } if k == key && entries.contains(x))
                    })
            })
        })
    }

    /// After a recovery by guardians, writes again, in every space held,
    /// each `keep` an entry of this person's holds where one of `keys`,
    /// keys their log has removed, signed that entry and nothing witnessed
    /// it: a succession (or any work) kept before the loss, by another of
    /// the person's devices when they confirmed it or with a retired
    /// device's work, is the person's work like any other, and stands again
    /// once kept (`spaces.md#a-succession-by-a-device-that-is-later-removed`).
    /// Only a `keep` for another key than the one that signed it is written
    /// again, and for removed keys only; the entry that carries it is not
    /// itself kept, so that nothing it rests on comes back with it. A device
    /// cannot vouch for its own past: a thief's `keep` of its own work keeps
    /// nothing. Only what another device kept stands. Returns the entries
    /// written.
    pub fn keep_earlier_keeps(&mut self, keys: &[KeyId]) -> anyhow::Result<Written> {
        let ident = self
            .identity
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("this device has no identity yet"))?;
        let (me, st) = (ident.id(), ident.state());
        let keys: Vec<&KeyId> = keys.iter().filter(|k| st.power(k).is_none()).collect();
        let mut wanted: BTreeMap<SpaceId, BTreeMap<KeyId, Vec<EntryId>>> = BTreeMap::new();
        for (id, h) in &self.spaces {
            let Some(sp) = h.space.as_ref() else {
                continue;
            };
            for x in &sp.validity().unwitnessed {
                let Some(e) = sp.dag().get(x) else { continue };
                if e.author() != me || !keys.contains(&&e.signer()) {
                    continue;
                }
                for o in e.ops() {
                    let SpaceOpBody::Keep { key, entries } = o.body() else {
                        continue;
                    };
                    if *key == e.signer() || st.power(key).is_some() {
                        continue;
                    }
                    let by_key = wanted.entry(*id).or_default();
                    by_key
                        .entry(*key)
                        .or_default()
                        .extend(entries.iter().copied());
                }
            }
        }
        // what a keep of this device's already lists, it does not list again
        for (id, by_key) in wanted.iter_mut() {
            for (key, xs) in by_key.iter_mut() {
                xs.sort();
                xs.dedup();
                xs.retain(|x| !self.kept_by_me_now(id, key, x));
            }
            by_key.retain(|_, xs| !xs.is_empty());
        }
        wanted.retain(|_, by_key| !by_key.is_empty());
        let mut written = Vec::new();
        for (id, by_key) in wanted {
            let h = self.spaces.get_mut(&id).expect("held");
            for (key, xs) in by_key {
                match h.write_keeps(ident, &self.keys, vec![SpaceOp::keep(key, &xs)]) {
                    Ok(bytes) => written.push((id, bytes)),
                    Err(e) => tracing::debug!("keeping an earlier keep in {}: {e:#}", short(&id)),
                }
            }
        }
        let ids: Vec<SpaceId> = written.iter().map(|(id, _)| *id).collect();
        for id in ids {
            self.settle(&id);
        }
        Ok(written)
    }

    /// Whether `x`, in `space`, is part of a succession the removed `key`
    /// made: a `succeed` nothing keeps, or what descends from one (a keep
    /// of it would keep the `succeed` too), or anything in a successor
    /// whose genesis that key signed and nothing keeps.
    fn ends_or_begins(&self, space: &SpaceId, x: &EntryId, key: &KeyId) -> bool {
        let Some(sp) = self.spaces.get(space).and_then(|h| h.space.as_ref()) else {
            return false;
        };
        let dag = sp.dag();
        let unwitnessed = &sp.validity().unwitnessed;
        let after_succeed = unwitnessed.iter().any(|y| {
            dag.get(y).is_some_and(|e| {
                e.signer() == *key
                    && e.ops()
                        .iter()
                        .any(|o| matches!(o.body(), cardinal_space::SpaceOpBody::Succeed { .. }))
            }) && dag.is_ancestor_or_self(y, x)
        });
        let begun = sp.succeeds().is_some()
            && unwitnessed.contains(space)
            && dag.get(space).is_some_and(|g| g.signer() == *key);
        after_succeed || begun
    }

    /// Keeps, in each of `spaces`, everything this person's removed devices
    /// wrote that nothing witnessed: the account and relationships the
    /// guardians gave back after a recovery that kept no old key (D80),
    /// whose every entry is such work. Returns the entries written.
    pub fn keep_given_back(&mut self, spaces: &[SpaceId]) -> anyhow::Result<Written> {
        let ident = self
            .identity
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("this device has no identity yet"))?;
        let me = ident.id();
        let st = ident.state();
        let mut written = Vec::new();
        for id in spaces {
            let Some(h) = self.spaces.get_mut(id) else {
                continue;
            };
            let Some(space) = h.space.as_ref() else {
                continue;
            };
            let dag = space.dag();
            let mut by_key: BTreeMap<KeyId, Vec<EntryId>> = BTreeMap::new();
            for x in &space.validity().unwitnessed {
                let Some(e) = dag.get(x) else { continue };
                if e.author() == me && st.power(&e.signer()).is_none() {
                    by_key.entry(e.signer()).or_default().push(*x);
                }
            }
            for (key, xs) in by_key {
                let dag = h.space.as_ref().expect("open").dag();
                let mut latest: Vec<EntryId> = xs
                    .iter()
                    .filter(|x| !xs.iter().any(|y| y != *x && dag.is_ancestor(x, y)))
                    .copied()
                    .collect();
                latest.sort();
                let bytes = h.write_keeps(ident, &self.keys, vec![SpaceOp::keep(key, &latest)])?;
                written.push((*id, bytes));
            }
        }
        for id in spaces {
            if self.spaces.contains_key(id) {
                self.settle(id);
            }
        }
        Ok(written)
    }

    /// Keeps what `key` wrote in a space ([`Holder::witness`]).
    pub fn witness(&mut self, space: &SpaceId, key: &KeyId) -> anyhow::Result<Option<Vec<u8>>> {
        let ident = self
            .identity
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("this device has no identity yet"))?;
        let h = self
            .spaces
            .get_mut(space)
            .ok_or_else(|| anyhow::anyhow!("space not held"))?;
        let written = h.witness(ident, &self.keys, key);
        self.settle(space);
        written
    }

    /// Starts a new epoch in a space if one is due
    /// ([`Holder::rotate_if_due`]).
    pub fn rotate_if_due(&mut self, space: &SpaceId) -> anyhow::Result<Option<Vec<u8>>> {
        let ident = self
            .identity
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("this device has no identity yet"))?;
        let h = self
            .spaces
            .get_mut(space)
            .ok_or_else(|| anyhow::anyhow!("space not held"))?;
        let written = h.rotate_if_due(ident, &self.keys);
        self.settle(space);
        written
    }

    /// Writes one entry with `ops` concurrent with `exclude`
    /// ([`Holder::write_concurrent`]).
    pub fn write_entry_concurrent(
        &mut self,
        space: &SpaceId,
        exclude: &[EntryId],
        ops: Vec<SpaceOp>,
    ) -> anyhow::Result<(EntryId, Vec<u8>)> {
        let ident = self
            .identity
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("this device has no identity yet"))?;
        let h = self
            .spaces
            .get_mut(space)
            .ok_or_else(|| anyhow::anyhow!("space not held"))?;
        let written = h.write_concurrent(ident, &self.keys, exclude, ops);
        self.settle(space);
        written
    }

    /// The account space, once held and open: the one with the account
    /// profile that is this person's own (`profiles.md#account`, "Which
    /// space it is"). A device holds other people's spaces too, and one of
    /// those is never the account, whatever profile its genesis claims.
    pub fn account(&self) -> Option<&Holder> {
        let own = |h: &&Holder| h.profile() == Some(Profile::ACCOUNT) && self.own_alone(h);
        self.spaces.values().find(own)
    }

    /// Whether a space is this person's own and nobody else's: its genesis
    /// was written by their identity, counts, and names that identity as
    /// owner and nobody else. Nobody else can make such a space, since it
    /// takes a signature by a key of the identity; so it is one this
    /// person's devices made, however it reached this one.
    fn own_alone(&self, h: &Holder) -> bool {
        let me = self.identity.as_ref().map(|i| i.id());
        let (Some(me), Some(sp)) = (me, h.space.as_ref()) else {
            return false;
        };
        let Some(genesis) = sp.entry(&sp.id()) else {
            return false;
        };
        let named = genesis.ops().iter().filter_map(|op| match op.body() {
            cardinal_space::SpaceOpBody::AddMember { identity, role, .. } => {
                Some((*identity, *role))
            }
            _ => None,
        });
        let named: Vec<([u8; 32], u64)> = named.collect();
        let owner = cardinal_space::entry::OWNER;
        sp.creator() == me && sp.validity().is_valid(&sp.id()) && named == [(me, owner)]
    }

    /// Makes a space's log refuse what is appended from now on.
    #[cfg(test)]
    pub fn break_log_for_test(&mut self, space: &SpaceId) {
        self.spaces
            .get_mut(space)
            .expect("held")
            .file
            .break_for_test();
    }

    /// This person's identity, once the device has one.
    pub fn me(&self) -> Option<[u8; 32]> {
        self.identity.as_ref().map(|i| i.id())
    }

    /// The account space id.
    pub fn account_id(&self) -> Option<SpaceId> {
        self.account().map(|h| h.id)
    }

    /// The files space: the one the account space lists first, else any
    /// files space held.
    pub fn files_id(&self) -> Option<SpaceId> {
        if let Some(acc) = self.account().and_then(|h| h.space.as_ref()) {
            for rec in account::spaces(acc.state()) {
                if self
                    .spaces
                    .get(&rec.space)
                    .and_then(|h| h.profile())
                    .is_some_and(|p| p == Profile::FILES)
                {
                    return Some(rec.space);
                }
            }
        }
        // one of this person's own, never a files space someone shared
        let own = |h: &&Holder| h.profile() == Some(Profile::FILES) && self.own_alone(h);
        self.spaces.values().find(own).map(|h| h.id)
    }

    /// The name the person suggests for themselves, from the account's
    /// self node, if it has one with a name in it.
    pub fn self_name(&self) -> Option<String> {
        let acc = self.account()?.space.as_ref()?;
        let (_, name) = account::self_node(acc.state())?;
        (!name.is_empty()).then_some(name)
    }

    /// Device names from the account space.
    pub fn device_names(&self) -> HashMap<KeyId, String> {
        let mut m = HashMap::new();
        if let Some(acc) = self.account().and_then(|h| h.space.as_ref()) {
            for d in account::devices(acc.state()) {
                m.insert(d.key, d.name);
            }
        }
        m
    }

    /// The discovery secret from the account space.
    pub fn discovery_secret(&self) -> Option<[u8; 32]> {
        let acc = self.account()?.space.as_ref()?;
        acc.state()
            .children(&ROOT)
            .into_iter()
            .filter(|n| n.kind == NodeKind::Uint(account::SECRET) && !n.deleted)
            .find(|n| n.field(1).and_then(|v| v.as_text()) == Some(DISCOVERY_PURPOSE))
            .and_then(|n| n.field(2)?.as_bytes()?.try_into().ok())
    }
}

/// `create` of a secret node in the account space.
pub fn create_secret(purpose: &str, value: &[u8]) -> SpaceOp {
    SpaceOp::create(
        NodeKind::Uint(account::SECRET),
        ROOT,
        purpose,
        Record::new().with(1, purpose).with(2, value.to_vec()),
    )
}

/// Whether a path holds an identity already.
pub fn has_identity(paths: &Paths) -> bool {
    paths.identity_log().exists()
        && std::fs::metadata(paths.identity_log()).is_ok_and(|m| m.len() > 0)
}

/// Removes a directory's contents if it exists.
pub fn clear_dir(p: &Path) -> std::io::Result<()> {
    if p.exists() {
        std::fs::remove_dir_all(p)?;
    }
    std::fs::create_dir_all(p)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::setup;
    use cardinal_space::entry::{ADMIN, OWNER, READER, WRITER};
    use cardinal_space::{group, relationship, Member};

    /// A person with one device, as `cardinal init` leaves it.
    struct Person {
        _dir: tempfile::TempDir,
        core: Core,
        /// The key of their recovery words, which nobody's device holds.
        root: cardinal_crypto::SigningKey,
    }

    impl Person {
        fn new() -> Person {
            let dir = tempfile::tempdir().unwrap();
            let paths = Paths::at(dir.path());
            let p = setup::prepare(&paths).unwrap();
            let root = p.phrase().root_signing_key();
            setup::install(&paths, p, &Config::default(), "Me").unwrap();
            let keys = Arc::new(Keys::load_or_create(&paths.device_key()).unwrap());
            let core = Core::load(&paths, keys).unwrap();
            Person {
                _dir: dir,
                core,
                root,
            }
        }

        fn id(&self) -> [u8; 32] {
            self.core.identity.as_ref().unwrap().id()
        }

        fn log(&self) -> Vec<Vec<u8>> {
            self.core.identity.as_ref().unwrap().all_entries()
        }

        fn enc(&self) -> HybridPublicKey {
            let ident = self.core.identity.as_ref().unwrap();
            ident.enc.first().unwrap().public_key().clone()
        }

        /// Takes another person's identity log, as an invitation does.
        fn meets(&mut self, other: &Person) {
            self.core.ingest_other(other.id(), &other.log()).unwrap();
        }

        /// A genesis this person writes, of `profile`, naming `members`.
        fn genesis(&self, profile: Profile, members: &[([u8; 32], u64)], to: &Person) -> Vec<u8> {
            let ident = self.core.identity.as_ref().unwrap();
            let mut ops: Vec<SpaceOp> = members
                .iter()
                .map(|(who, role)| SpaceOp::add_member(*who, *role))
                .collect();
            ops.extend(relationship::genesis_ops(self.id(), to.id()).split_off(2));
            let (_, sealed) = Space::create_with(
                profile,
                &ident.log,
                &self.core.keys.device.signing,
                &[&self.enc(), &to.enc()],
                ops,
                Some(now_ms()),
            )
            .unwrap();
            sealed.encode()
        }

        fn space(&self, id: &SpaceId) -> &Space {
            self.core.spaces[id].space.as_ref().unwrap()
        }

        fn says(&mut self, space: &SpaceId, text: &str) -> Vec<u8> {
            let c = relationship::conversation(self.space(space)).unwrap();
            let op = relationship::create_message(c, text);
            self.core.write_entry(space, vec![op]).unwrap().1
        }

        fn said(&self, space: &SpaceId) -> Vec<String> {
            let all = relationship::messages(self.space(space));
            all.into_iter().map(|m| m.text).collect()
        }
    }

    /// D112 (`evolution.md#a-base-a-device-does-not-know`): once Bo's log
    /// names a base this software does not know, Ana's device relies on
    /// nothing of it: no key of his counts, what he writes in their space
    /// waits as if his log were not here, and her contacts list says to
    /// update. His own device cannot sign either, and does not call itself
    /// removed.
    #[test]
    fn an_identity_of_a_base_this_software_does_not_know() {
        use cardinal_identity::{IdentityOp, Protocol};
        let (mut ana, mut bo) = (Person::new(), Person::new());
        ana.meets(&bo);
        bo.meets(&ana);
        let (id, genesis) = ana.core.create_relationship(&bo.id()).unwrap();
        bo.core.accept_relationship(&genesis, &ana.id()).unwrap();
        let before = bo.says(&id, "before");
        ana.core.ingest_space(id, &[before]).unwrap();
        assert_eq!(ana.said(&id), ["before"]);
        let moved = {
            let keys = bo.core.keys.clone();
            let log = &mut bo.core.identity.as_mut().unwrap().log;
            let op = IdentityOp::set_protocol(&Protocol { base: [9; 32] });
            log.append(&keys.device.signing, vec![op]).unwrap().encode()
        };
        ana.core.ingest_other(bo.id(), &[moved]).unwrap();
        let st = ana.core.others[&bo.id()].log.state();
        assert_eq!(st.unknown_base, Some([9; 32]));
        assert!(st.keys.is_empty());
        // what he wrote, before the move included, no longer counts
        ana.core.identity_updated();
        assert!(ana.said(&id).is_empty(), "{:?}", ana.said(&id));
        assert_eq!(
            crate::contacts::cannot_check("Bo"),
            "Update to check Bo's identity"
        );
        // his own device holds its log unchecked too
        assert!(!bo.core.removed());
        assert!(bo.core.write_entry(&id, vec![]).is_err());
    }

    #[test]
    fn a_relationship_names_both_as_writers_and_no_owner() {
        let (mut ana, mut bo) = (Person::new(), Person::new());
        ana.meets(&bo);
        bo.meets(&ana);
        let (id, genesis) = ana.core.create_relationship(&bo.id()).unwrap();
        assert_eq!(
            bo.core.accept_relationship(&genesis, &ana.id()).unwrap(),
            id
        );
        let mut the_two = [ana.id(), bo.id()].map(|identity| Member {
            identity,
            role: WRITER,
        });
        the_two.sort();
        for p in [&ana, &bo] {
            let sp = p.space(&id);
            assert_eq!(sp.profile(), Profile::RELATIONSHIP);
            assert_eq!(sp.owner(), None);
            assert_eq!(sp.members(), the_two);
        }
        // What each writes counts for the other, judged as it arrives.
        let hello = ana.says(&id, "hello");
        bo.core.ingest_space(id, &[hello]).unwrap();
        let back = bo.says(&id, "hello yourself");
        ana.core.ingest_space(id, &[back]).unwrap();
        assert_eq!(ana.said(&id), ["hello", "hello yourself"]);
        assert_eq!(bo.said(&id), ana.said(&id));
        // Neither can add anyone: there is no admin, and nobody to make one.
        let stranger = SpaceOp::add_member([7; 32], READER);
        let (added, sealed) = ana.core.write_entry(&id, vec![stranger]).unwrap();
        bo.core.ingest_space(id, &[sealed]).unwrap();
        for p in [&ana, &bo] {
            assert!(!p.space(&id).validity().is_valid(&added));
            assert_eq!(p.space(&id).members(), the_two);
        }
        // And what was written beside that still reaches both.
        let more = bo.says(&id, "still here");
        ana.core.ingest_space(id, &[more]).unwrap();
        assert_eq!(ana.said(&id).len(), 3);
        // What a restart loads is what was held.
        let paths = ana.core.paths().clone();
        let again = Core::load(&paths, ana.core.keys.clone()).unwrap();
        let sp = again.spaces[&id].space.as_ref().unwrap();
        assert_eq!(sp.validity().valid, ana.space(&id).validity().valid);
        assert_eq!(sp.members(), the_two);
    }

    /// P1 (`profiles.md#account`, "Which space it is"). A device's account
    /// is the space its own identity wrote, with the account profile, that
    /// names that identity as owner and nobody else. A space that a
    /// contact made is never it, whatever profile its genesis claims and
    /// whatever its id: here one that sorts before the real one, as a
    /// contact can make by trying a few.
    #[test]
    fn a_space_a_contact_made_is_never_the_account() {
        use cardinal_space::account::{self, Regard};
        let (mut ana, mut bo) = (Person::new(), Person::new());
        ana.meets(&bo);
        bo.meets(&ana);
        bo.knows(&ana, "Ana");
        let real = bo.core.account_id().unwrap();
        let files = bo.core.files_id().unwrap();
        let his = bo.enc();
        let made = |profile: Profile, roles: &[([u8; 32], u64)], below: &SpaceId| {
            let ident = ana.core.identity.as_ref().unwrap();
            let ops: Vec<SpaceOp> = roles
                .iter()
                .map(|(who, role)| SpaceOp::add_member(*who, *role))
                .collect();
            (0..400).find_map(|n| {
                let (space, sealed) = Space::create_with(
                    profile,
                    &ident.log,
                    &ana.core.keys.device.signing,
                    &[&ana.enc(), &his],
                    ops.clone(),
                    Some(now_ms() + n),
                )
                .unwrap();
                (space.id() < *below).then(|| (space.id(), sealed.encode()))
            })
        };
        let (a, b) = (ana.id(), bo.id());
        // The contact owns it, and the device's person is a writer in it.
        let (fake, genesis) = made(Profile::ACCOUNT, &[(a, OWNER), (b, WRITER)], &real).unwrap();
        // In it, a contact record of the contact's choosing.
        bo.core.ingest_space(fake, &[genesis]).unwrap();
        assert!(
            bo.core.spaces[&fake].space.is_some(),
            "the offered space is held"
        );
        assert_eq!(bo.core.account_id(), Some(real));
        let known: Vec<String> = bo.core.contacts().into_iter().map(|c| c.petname).collect();
        assert_eq!(known, ["Ana"]);
        // What this device writes to its account goes to its own.
        let account = bo.core.account_id().unwrap();
        let contact = account::create_contact(&[9; 32], "Cy", &[7; 32], Regard::default());
        bo.core.write_entry(&account, vec![contact]).unwrap();
        assert_eq!(bo.space(&fake).dag().len(), 1);
        // Nor one that names the person as owner, written by the contact;
        // nor one of their own with someone else in it.
        let (fake, genesis) = made(Profile::ACCOUNT, &[(a, WRITER), (b, OWNER)], &real).unwrap();
        bo.core.ingest_space(fake, &[genesis]).unwrap();
        assert_eq!(bo.core.account_id(), Some(real));
        // And a files space a contact made is not this person's files.
        let (fake, genesis) = made(Profile::FILES, &[(a, OWNER), (b, WRITER)], &files).unwrap();
        bo.core.ingest_space(fake, &[genesis]).unwrap();
        assert_eq!(bo.core.files_id(), Some(files));
        // An offer is never of an account or of a relationship: none of
        // these is shown as one, and a relationship a contact sent this
        // way is nobody's.
        let top = [255; 32];
        let (fake, genesis) =
            made(Profile::RELATIONSHIP, &[(a, WRITER), (b, WRITER)], &top).unwrap();
        bo.core.ingest_space(fake, &[genesis]).unwrap();
        let listed = crate::groups::list_of_by_name(&bo.core);
        assert_eq!(listed["offers"], serde_json::json!([]), "{listed}");
        assert_eq!(listed["groups"], serde_json::json!([]), "{listed}");
        assert_eq!(bo.core.contacts().len(), 2);
        // A restart finds the same.
        bo.restarts();
        assert_eq!(bo.core.account_id(), Some(real));
        assert_eq!(bo.core.files_id(), Some(files));
    }

    #[test]
    fn the_invitee_keeps_only_a_space_between_the_two_of_them() {
        let (mut ana, mut bo, mut cy) = (Person::new(), Person::new(), Person::new());
        ana.meets(&bo);
        bo.meets(&ana);
        bo.meets(&cy);
        cy.meets(&bo);
        let (a, b, c) = (ana.id(), bo.id(), cy.id());
        let rel = Profile::RELATIONSHIP;
        // Anyone can seal a genesis to a public key. Each of these is a
        // space Ana could make, and none is a relationship with Bo.
        let not_theirs: [(&str, Vec<u8>); 10] = [
            (
                "an owner",
                ana.genesis(rel, &[(a, OWNER), (b, WRITER)], &bo),
            ),
            (
                "someone else in it",
                ana.genesis(rel, &[(a, WRITER), (b, WRITER), (c, READER)], &bo),
            ),
            (
                "the invitee only reads",
                ana.genesis(rel, &[(a, WRITER), (b, READER)], &bo),
            ),
            (
                "the inviter only reads",
                ana.genesis(rel, &[(a, READER), (b, WRITER)], &bo),
            ),
            (
                "a second role for one of them",
                ana.genesis(rel, &[(a, WRITER), (b, WRITER), (b, READER)], &bo),
            ),
            (
                "one of them named twice, which is three additions",
                ana.genesis(rel, &[(a, WRITER), (b, WRITER), (b, WRITER)], &bo),
            ),
            (
                "an admin and no owner, which starts nothing",
                ana.genesis(rel, &[(a, ADMIN), (b, WRITER)], &bo),
            ),
            (
                "the invitee is not in it",
                ana.genesis(rel, &[(a, WRITER), (c, WRITER)], &bo),
            ),
            (
                "another profile",
                ana.genesis(group::GROUP, &[(a, WRITER), (b, WRITER)], &bo),
            ),
            (
                "someone else wrote it",
                cy.genesis(rel, &[(a, WRITER), (b, WRITER)], &bo),
            ),
        ];
        let before = bo.core.spaces.len();
        for (what, genesis) in &not_theirs {
            let got = bo.core.accept_relationship(genesis, &a);
            assert!(got.is_err(), "kept a genesis with {what}");
            assert_eq!(bo.core.spaces.len(), before, "{what}");
        }
        // The one that is, is kept; and once only.
        let good = ana.genesis(rel, &[(a, WRITER), (b, WRITER)], &bo);
        let id = bo.core.accept_relationship(&good, &a).unwrap();
        assert!(bo.core.spaces.contains_key(&id));
        assert!(bo.core.accept_relationship(&good, &a).is_err());
        // Cy's own relationship with Bo is not Ana's to offer.
        let theirs = cy.genesis(rel, &[(c, WRITER), (b, WRITER)], &bo);
        assert!(bo.core.accept_relationship(&theirs, &a).is_err());
        assert!(bo.core.accept_relationship(&theirs, &c).is_ok());
    }

    impl Person {
        /// Everything this person holds of a space, as a device fetching it
        /// from theirs would get it.
        fn all_of(&self, space: &SpaceId) -> Vec<Vec<u8>> {
            let all = self.space(space).sealed_entries();
            all.map(|(_, s)| s.encode()).collect()
        }

        fn takes(&mut self, space: &SpaceId, entries: &[Vec<u8>]) {
            self.core.ingest_space(*space, entries).unwrap();
        }

        fn role(&self, space: &SpaceId, who: &Person) -> Option<u64> {
            self.space(space).role_of(&who.id())
        }
    }

    #[test]
    fn a_group_has_one_owner_and_its_admins_add() {
        let mut p = [Person::new(), Person::new(), Person::new()];
        for i in 0..3 {
            for j in 0..3 {
                if i != j {
                    let (log, id) = (p[j].log(), p[j].id());
                    p[i].core.ingest_other(id, &log).unwrap();
                }
            }
        }
        let [mut ana, mut bo, mut cy] = p;
        let bo_shown = [(bo.id(), "Bo".to_owned())];
        let g = ana
            .core
            .create_group("Garden club", "Ana", &bo_shown)
            .unwrap();
        bo.takes(&g, &ana.all_of(&g));
        for who in [&ana, &bo] {
            let sp = who.space(&g);
            // whoever made it owns it, and nobody else ever will
            assert_eq!(sp.owner(), Some(ana.id()));
            assert_eq!(who.role(&g, &ana), Some(OWNER));
            assert_eq!(who.role(&g, &bo), Some(WRITER));
        }
        // A writer adds nobody.
        let cy_shown = [(cy.id(), "Cy".to_owned())];
        let tried = bo.core.add_to_group(&g, &cy_shown).unwrap();
        ana.takes(&g, &[tried]);
        assert_eq!(ana.role(&g, &cy), None);
        assert_eq!(bo.role(&g, &cy), None);
        // The owner makes Bo an admin, and then Bo does.
        let admin = SpaceOp::add_member(bo.id(), ADMIN);
        let (_, made) = ana.core.write_entry(&g, vec![admin]).unwrap();
        bo.takes(&g, &[made]);
        let added = bo.core.add_to_group(&g, &cy_shown).unwrap();
        ana.takes(&g, &[added]);
        cy.takes(&g, &bo.all_of(&g));
        for who in [&ana, &bo, &cy] {
            assert_eq!(who.role(&g, &cy), Some(WRITER));
            assert_eq!(who.role(&g, &bo), Some(ADMIN));
        }
        // Nobody makes an owner, the owner included.
        let owner = ana.id();
        for (who, of) in [(&mut bo, cy.id()), (&mut ana, cy.id())] {
            let crown = SpaceOp::add_member(of, OWNER);
            let (id, _) = who.core.write_entry(&g, vec![crown]).unwrap();
            assert!(!who.space(&g).validity().is_valid(&id));
            assert_eq!(who.space(&g).owner(), Some(owner));
        }
        assert_eq!(ana.role(&g, &cy), Some(WRITER));
    }

    #[test]
    fn whoever_leaves_a_group_is_left_out_of_its_next_key() {
        let mut p = [Person::new(), Person::new(), Person::new()];
        for i in 0..3 {
            for j in 0..3 {
                if i != j {
                    let (log, id) = (p[j].log(), p[j].id());
                    p[i].core.ingest_other(id, &log).unwrap();
                }
            }
        }
        let [mut ana, mut bo, mut cy] = p;
        let both = [(bo.id(), "Bo".to_owned()), (cy.id(), "Cy".to_owned())];
        let g = ana.core.create_group("Garden club", "Ana", &both).unwrap();
        bo.takes(&g, &ana.all_of(&g));
        cy.takes(&g, &ana.all_of(&g));
        // Being added is an offer: Cy is in it once they write in it.
        assert!(!group::joined(cy.space(&g), &cy.id()));
        let hello = cy.says(&g, "hello");
        ana.takes(&g, std::slice::from_ref(&hello));
        bo.takes(&g, &[hello]);
        assert!(group::joined(cy.space(&g), &cy.id()));
        assert!(ana.core.shares(&cy.id(), &g));

        // Cy leaves. That is a statement: nothing stops being valid, and
        // Cy is still among those the group's entries name.
        let valid_before = ana.space(&g).validity().valid.len();
        let (leave, gone) = cy.core.write_entry(&g, vec![SpaceOp::leave()]).unwrap();
        ana.takes(&g, std::slice::from_ref(&gone));
        bo.takes(&g, &[gone]);
        for who in [&ana, &bo, &cy] {
            let sp = who.space(&g);
            assert!(sp.validity().is_valid(&leave));
            assert!(sp.has_left(&cy.id()) && !sp.has_left(&bo.id()));
            assert_eq!(who.role(&g, &cy), Some(WRITER));
            assert_eq!(sp.present().len(), 2);
            assert!(!group::joined(sp, &cy.id()));
        }
        assert_eq!(ana.space(&g).validity().valid.len(), valid_before + 1);
        // The others send Cy nothing more of it.
        assert!(!ana.core.shares(&cy.id(), &g) && !bo.core.shares(&cy.id(), &g));
        assert!(ana.core.shares(&bo.id(), &g));

        // Whoever writes next starts a new key, in that entry, and it is
        // not wrapped for Cy.
        let before = bo.space(&g).current_epoch();
        let after_cy = bo.says(&g, "after cy");
        let entry = *bo.space(&g).heads().first().unwrap();
        assert!(bo.space(&g).entry(&entry).unwrap().starts_epoch());
        assert_ne!(bo.space(&g).current_epoch(), before);
        ana.takes(&g, std::slice::from_ref(&after_cy));
        assert_eq!(ana.said(&g), ["hello", "after cy"]);
        cy.takes(&g, &[after_cy]);
        assert!(!cy.space(&g).dag().contains(&entry), "Cy opened it");
        assert_eq!(cy.said(&g), ["hello"]);
        // One new key is enough: the next entry is written under it.
        let more = ana.says(&g, "just us");
        let entry = *ana.space(&g).heads().first().unwrap();
        assert!(!ana.space(&g).entry(&entry).unwrap().starts_epoch());
        bo.takes(&g, std::slice::from_ref(&more));
        cy.takes(&g, &[more]);
        assert_eq!(bo.said(&g).len(), 3);
        assert_eq!(cy.said(&g), ["hello"]);

        // Added again, Cy is back: offered it again, with the key that is
        // current now, and in it once they write in it again.
        let again = [(cy.id(), "Cy".to_owned())];
        let added = ana.core.add_to_group(&g, &again).unwrap();
        bo.takes(&g, std::slice::from_ref(&added));
        cy.takes(&g, &[added]);
        for who in [&ana, &bo, &cy] {
            assert!(!who.space(&g).has_left(&cy.id()));
            assert!(!group::joined(who.space(&g), &cy.id()));
        }
        assert!(ana.core.shares(&cy.id(), &g));
        // history is shared, so Cy now reads what was written meanwhile
        assert_eq!(cy.said(&g), ["hello", "after cy", "just us"]);
        let back = cy.says(&g, "back");
        ana.takes(&g, &[back]);
        assert!(group::joined(ana.space(&g), &cy.id()));
        assert!(group::joined(cy.space(&g), &cy.id()));
    }

    /// Whom a reach node set in a space would tell where this person's
    /// hosts are, who has no host of theirs already: every other member
    /// still in it who is not a contact, or is one this person refused
    /// (`hosts.md#telling-others-where-to-reach-you`).
    #[test]
    fn whom_a_reach_node_would_tell() {
        use cardinal_space::account::{self, Regard};
        let mut p = [Person::new(), Person::new(), Person::new()];
        for i in 0..3 {
            for j in 0..3 {
                if i != j {
                    let (log, id) = (p[j].log(), p[j].id());
                    p[i].core.ingest_other(id, &log).unwrap();
                }
            }
        }
        let [mut ana, mut bo, mut cy] = p;
        let both = [(bo.id(), "Bo".to_owned()), (cy.id(), "Cy".to_owned())];
        let g = ana.core.create_group("Garden club", "Ana", &both).unwrap();
        bo.takes(&g, &ana.all_of(&g));
        cy.takes(&g, &ana.all_of(&g));
        // Bo knows nobody yet: both of the others would learn.
        let mut both = vec![ana.id(), cy.id()];
        both.sort();
        assert_eq!(bo.core.not_contacts_in(&g), both);
        // Ana becomes his contact. Being offered the group, and not yet
        // in it, Cy reads it all the same.
        let account = bo.core.account_id().unwrap();
        let contact = account::create_contact(&ana.id(), "Ana", &[7; 32], Regard::default());
        bo.core.write_entry(&account, vec![contact]).unwrap();
        assert_eq!(bo.core.not_contacts_in(&g), [cy.id()]);
        // Someone he refused is no contact for this, whatever else they are.
        let node = bo.core.contacts()[0].node;
        let refuse = account::set_field(node, account::REFUSED, true);
        bo.core.write_entry(&account, vec![refuse]).unwrap();
        assert_eq!(bo.core.not_contacts_in(&g), both);
        let unrefuse = account::set_field(node, account::REFUSED, false);
        bo.core.write_entry(&account, vec![unrefuse]).unwrap();
        // Whoever left is told nothing more.
        let (_, gone) = cy.core.write_entry(&g, vec![SpaceOp::leave()]).unwrap();
        bo.takes(&g, &[gone]);
        assert!(bo.core.not_contacts_in(&g).is_empty());
        // A space that is not here tells nobody anything.
        assert!(bo.core.not_contacts_in(&[9; 32]).is_empty());
    }

    impl Person {
        /// Makes this person's one device a host of theirs, at `address`.
        fn hosts_at(&mut self, address: &str) {
            use cardinal_space::grant::{Endpoint, Grant, MAILBOX, STORAGE};
            let account = self.core.account_id().unwrap();
            let me = self.core.keys.key();
            let grant = Grant {
                host: self.id(),
                served: self.id(),
                // as `cardinal host` makes one: storage too, so it is no
                // device that named itself (D72)
                services: vec![MAILBOX, STORAGE],
                quota: None,
                storage_bytes: None,
                retention_days: None,
                endpoints: vec![Endpoint::parse(address).unwrap()],
                link_key: self.core.keys.link.public_key().clone(),
            }
            .sign(&self.core.keys.device.signing);
            let devices = account::devices(self.space(&account).state());
            let node = devices.iter().find(|d| d.key == me).unwrap().node;
            let ops = vec![
                account::set_field(node, 4, true),
                account::create_host(&grant),
            ];
            self.core.write_entry(&account, ops).unwrap();
            assert_eq!(self.core.mailboxes().len(), 1);
        }

        /// Records `other` as a contact, as accepting an invitation does.
        fn knows(&mut self, other: &Person, name: &str) {
            use cardinal_space::account::Regard;
            let account = self.core.account_id().unwrap();
            let contact = account::create_contact(&other.id(), name, &[7; 32], Regard::default());
            self.core.write_entry(&account, vec![contact]).unwrap();
        }

        /// The id of the space a sealed genesis starts.
        fn space_of(&self, genesis: &[u8]) -> SpaceId {
            let sealed = cardinal_space::SealedEntry::decode(genesis).unwrap();
            let ident = self.core.identity.as_ref().unwrap();
            let opened = Space::open_genesis(&sealed, &ident.key_refs(), None).unwrap();
            opened.id()
        }

        /// Sets this person's reach node in a space, to one host or none:
        /// the host they have, if they have one.
        fn says_reach(&mut self, space: &SpaceId, host: bool) -> Vec<u8> {
            let hosts = self.core.mailboxes();
            let key = hosts.first().map(|(g, _)| *g.link_key.x25519());
            let reach = relationship::Reach {
                endpoints: Vec::new(),
                host: key.unwrap_or([9; 32]),
                token: cardinal_crypto::random_bytes(),
                extra: Default::default(),
            };
            let list = if host { vec![reach] } else { Vec::new() };
            // the person's answer, recorded in the account first (D75)
            let account = self.core.account_id().unwrap();
            let st = self.space(&account).state();
            let record = match host {
                true => account::yes_ops(st, &[*space], &key.into_iter().collect::<Vec<_>>()),
                false => account::say_no_ops(st, space, "a space"),
            };
            if !record.is_empty() {
                self.core.write_entry(&account, record).unwrap();
            }
            let op = relationship::set_reach(&self.id(), &list);
            self.core.write_entry(space, vec![op]).unwrap().1
        }

        /// Stops this person's device being a host, as `host --off` does.
        fn hosts_no_longer(&mut self) {
            let account = self.core.account_id().unwrap();
            let me = self.core.keys.key();
            let state = self.space(&account).state();
            let device = account::devices(state).into_iter().find(|d| d.key == me);
            let mut ops = vec![account::set_field(device.unwrap().node, 4, false)];
            let hosts = account::hosts(state).into_iter();
            ops.extend(hosts.map(|h| SpaceOp::delete(h.node)));
            self.core.write_entry(&account, ops).unwrap();
            assert!(self.core.mailboxes().is_empty());
        }
    }

    /// D107: a grant to itself, as 0.1.29 wrote, is read as what the
    /// device node now says, and once the node says it, the node is what
    /// is read; writing it again writes nothing.
    #[test]
    fn a_grant_to_itself_reads_as_the_device_node_until_it_is_written() {
        use cardinal_space::grant::{MAILBOX, STORAGE};
        let mut ana = Person::new();
        ana.hosts_at("203.0.113.5:7171");
        let me = ana.core.keys.key();
        let legacy = ana.core.own_hosts();
        assert_eq!(legacy.len(), 1);
        assert!(legacy[0].0.services.contains(&STORAGE));
        let account = ana.core.account_id().unwrap();
        let ops = {
            let st = ana.space(&account).state();
            let mut ops: Vec<SpaceOp> = account::hosts(st)
                .iter()
                .map(|h| SpaceOp::delete(h.node))
                .collect();
            ops.extend(account::own_host_ops(
                st,
                &me,
                true,
                true,
                &legacy[0].0.endpoints,
                true,
            ));
            ops
        };
        ana.core.write_entry(&account, ops).unwrap();
        let now = ana.core.own_hosts();
        assert_eq!(now.len(), 1);
        let (g, device) = &now[0];
        assert_eq!(*device, me);
        assert_eq!(g.endpoints, legacy[0].0.endpoints);
        assert_eq!(g.link_key, legacy[0].0.link_key);
        assert!(g.services.contains(&MAILBOX) && g.services.contains(&STORAGE));
        assert!(account::hosts(ana.space(&account).state()).is_empty());
        assert_eq!(ana.core.mailboxes().len(), 1);
        let again = account::own_host_ops(
            ana.space(&account).state(),
            &me,
            true,
            true,
            &legacy[0].0.endpoints,
            true,
        );
        assert!(again.is_empty(), "{again:?}");
        // and off: nothing says it is a host any more
        let off = account::own_host_ops(ana.space(&account).state(), &me, false, false, &[], false);
        ana.core.write_entry(&account, off).unwrap();
        assert!(ana.core.own_hosts().is_empty() && ana.core.mailboxes().is_empty());
    }

    fn four() -> [Person; 4] {
        let mut p = [Person::new(), Person::new(), Person::new(), Person::new()];
        for i in 0..4 {
            for j in 0..4 {
                if i != j {
                    let (log, id) = (p[j].log(), p[j].id());
                    p[i].core.ingest_other(id, &log).unwrap();
                }
            }
        }
        p
    }

    /// `hosts.md#telling-others-where-to-reach-you`: software names a
    /// person's hosts unasked only when they join where everyone else is
    /// their contact. Anywhere else it asks first. The answer is the
    /// person's, the list is where it is kept, and no device goes against
    /// it: an empty list stays empty until they say otherwise.
    #[test]
    fn the_list_of_hosts_is_the_persons_answer() {
        let [mut ana, mut bo, cy, _] = four();
        bo.knows(&ana, "Ana");
        let both = [(bo.id(), "Bo".to_owned()), (cy.id(), "Cy".to_owned())];
        let g = ana.core.create_group("Garden club", "Ana", &both).unwrap();
        bo.takes(&g, &ana.all_of(&g));

        // Offered a group with Cy in it, who is not his contact. With no
        // host there is nothing anyone would learn, and nothing to ask.
        let t = bo.core.telling(&g);
        assert_eq!(
            (t.who.as_slice(), t.hosted, t.joined),
            (&[cy.id()][..], false, false)
        );
        assert!(!t.ask() && !t.sets_unasked());
        // With a host he is asked, and told who would learn what.
        bo.hosts_at("203.0.113.5:7171");
        let t = bo.core.telling(&g);
        assert!(t.ask() && !t.sets_unasked());
        assert_eq!(t.what, ["203.0.113.5:7171"]);
        // Joining shares as he says. With nothing said it shares only
        // among contacts, which these are not.
        assert!(t.joins_sharing(Some(true)) && !t.joins_sharing(Some(false)));
        assert!(!t.joins_sharing(None));

        // He joins and says no: the empty list, and nothing else. Nothing
        // fills it in, here or on another of his devices.
        bo.says_reach(&g, false);
        let t = bo.core.telling(&g);
        assert!(t.joined && t.set && !t.shared);
        assert!(!t.ask() && !t.sets_unasked() && !t.keeps_current());
        // not even once everyone there is his contact
        bo.knows(&cy, "Cy");
        let t = bo.core.telling(&g);
        assert!(t.who.is_empty() && !t.sets_unasked() && !t.empties_unasked());
        // and it survives a restart: it is in the space
        bo.restarts();
        let t = bo.core.telling(&g);
        assert!(t.set && !t.shared && !t.sets_unasked() && !t.ask());

        // He says yes, on this device: named, and kept current from then
        // on. Nothing empties it.
        bo.says_reach(&g, true);
        let t = bo.core.telling(&g);
        assert!(t.shared && !t.sets_unasked() && t.keeps_current());
        assert!(!t.empties_unasked() && t.unnamed == 0);
        // And no again: as it was.
        bo.says_reach(&g, false);
        let t = bo.core.telling(&g);
        assert!(!t.shared && !t.sets_unasked() && !t.ask());

        // Ana made the group and knows them both: she is in it, and her
        // list was never set. That is her joining, among contacts: it is
        // set unasked, to her hosts, or to nothing as here, and then left
        // alone.
        ana.knows(&bo, "Bo");
        ana.knows(&cy, "Cy");
        let t = ana.core.telling(&g);
        assert!(t.joined && !t.set && t.sets_unasked() && !t.ask());
        assert!(t.joins_sharing(None));
        ana.says_reach(&g, false);
        assert!(!ana.core.telling(&g).sets_unasked());
        // A host she takes up later is named in no group until she says
        // where: nobody can tell her empty list from a no.
        ana.hosts_at("203.0.113.6:7171");
        let t = ana.core.telling(&g);
        assert!(t.hosted && t.unnamed == 1);
        assert!(!t.sets_unasked() && !t.ask());
    }

    /// P10, D68, D75 (`hosts.md#telling-others-where-to-reach-you`). One
    /// of a person's devices says no: the record in the account, and the
    /// empty list. Another of their devices has both, a host to name, and
    /// nobody there but contacts. It must not name the hosts again, nor a
    /// host taken up later: only a yes takes the no out.
    #[test]
    fn a_device_does_not_fill_in_a_list_another_emptied() {
        let [mut ana, mut bo, cy, _] = four();
        bo.knows(&ana, "Ana");
        bo.hosts_at("203.0.113.5:7171");
        let both = [(bo.id(), "Bo".to_owned()), (cy.id(), "Cy".to_owned())];
        let club = ana.core.create_group("Garden club", "Ana", &both).unwrap();
        let bo_shown = [(bo.id(), "Bo".to_owned())];
        let choir = ana.core.create_group("Choir", "Ana", &bo_shown).unwrap();
        for g in [&club, &choir] {
            bo.takes(g, &ana.all_of(g));
        }
        for g in [&club, &choir] {
            // He shared his host there, and then, on another device,
            // stopped. This device has that entry of the space.
            bo.says_reach(g, true);
            assert!(bo.core.telling(g).shared);
            bo.says_reach(g, false);
            let t = bo.core.telling(g);
            assert!(t.joined && t.set && !t.shared && t.hosted);
            assert!(!t.sets_unasked(), "it names the hosts again");
            assert!(!t.keeps_current() && !t.ask());
            // and so it stays, through a restart
            bo.restarts();
            assert!(!bo.core.telling(g).sets_unasked());
        }
        // The same for a host he takes up later: among contacts too, it is
        // named in no group until he says so.
        ana.knows(&bo, "Bo");
        ana.says_reach(&choir, false);
        ana.hosts_at("203.0.113.6:7171");
        let t = ana.core.telling(&choir);
        assert!(t.who.is_empty() && t.hosted && !t.shared);
        assert!(!t.sets_unasked(), "a new host is named unasked");
    }

    /// D68, D70 (`profiles.md#reach`). Two of a person's devices set the
    /// list at the same moment, one to their host and one to nothing. The
    /// empty one wins wherever a host is looked up. Two lists that both
    /// name hosts both count, and a host named in both is one host.
    /// Nobody writes only to make the two one: nothing is due on any
    /// device until one writes its own entry or the person says yes or
    /// no.
    #[test]
    fn of_two_lists_an_empty_one_wins_and_nobody_writes_to_make_them_one() {
        let [mut ana, mut bo, mut cy, _] = four();
        bo.knows(&ana, "Ana");
        bo.hosts_at("203.0.113.5:7171");
        let own = *bo.core.keys.link.public_key().x25519();
        let bo_shown = [(bo.id(), "Bo".to_owned())];
        let g = ana.core.create_group("Choir", "Ana", &bo_shown).unwrap();
        bo.takes(&g, &ana.all_of(&g));
        bo.says_reach(&g, true);
        let me = bo.id();
        let one = |host: [u8; 32], n: u8| relationship::Reach {
            endpoints: Vec::new(),
            host,
            token: [n; 16],
            extra: Default::default(),
        };
        // A yes on one device, and a no on another at the same moment,
        // with the no in the account too (D75).
        let yes = relationship::set_reach(&me, &[one(own, 1)]);
        let (yes, _) = bo.core.write_entry(&g, vec![yes]).unwrap();
        let account = bo.core.account_id().unwrap();
        let record = account::say_no_ops(bo.space(&account).state(), &g, "Choir");
        bo.core.write_entry(&account, record).unwrap();
        let no = relationship::set_reach(&me, &[]);
        bo.core
            .write_entry_concurrent(&g, &[yes], vec![no])
            .unwrap();
        let t = bo.core.telling(&g);
        assert!(t.two && t.set && !t.shared);
        assert!(bo.core.reach_of(&g, &me).is_empty());
        assert!(!t.sets_unasked() && !t.keeps_current() && !t.empties_unasked());
        assert!(bo.nothing_due(&g, true) && bo.nothing_due(&g, false));
        // The token it had is still found, for what was left under it,
        // and is among those a no ends.
        assert_eq!(bo.core.space_of_token(&[1; 16]), Some(g));
        assert!(bo.core.tokens_given(&g, &own).contains(&[1; 16]));
        // The person says no: then there is one list.
        bo.says_reach(&g, false);
        let t = bo.core.telling(&g);
        assert!(!t.two && !t.shared && !t.sets_unasked());

        // Two lists that both name hosts: both count, the later first. His
        // host is in both, with two tokens, and is one host.
        let first = relationship::set_reach(&me, &[one(own, 1), one([7; 32], 2)]);
        let (first, _) = bo.core.write_entry(&g, vec![first]).unwrap();
        let second = relationship::set_reach(&me, &[one([8; 32], 3), one(own, 4)]);
        let (second, _) = bo
            .core
            .write_entry_concurrent(&g, &[first], vec![second])
            .unwrap();
        let dag = bo.space(&g).dag();
        let read = match dag.position(&first) > dag.position(&second) {
            true => vec![one(own, 1), one([7; 32], 2), one([8; 32], 3)],
            false => vec![one([8; 32], 3), one(own, 4), one([7; 32], 2)],
        };
        assert_eq!(bo.core.reach_of(&g, &me), read);
        assert_eq!(bo.space(&g).state().reach_values(&me, 1).len(), 2);
        let t = bo.core.telling(&g);
        assert!(t.two && t.shared && t.keeps_current() && t.unnamed == 0);
        // Both tokens serve, named in what is read or not.
        for token in [[1; 16], [4; 16]] {
            assert_eq!(bo.core.space_of_token(&token), Some(g));
            assert!(bo.core.tokens_given(&g, &own).contains(&token));
        }
        // Nothing is due for that, on his host or on any other device.
        assert!(bo.nothing_due(&g, true) && !t.sets_unasked());
        // Cy, whom he does not know, is added: he is to be told, and
        // nothing waits for that.
        let cy_shown = [(cy.id(), "Cy".to_owned())];
        let added = ana.core.add_to_group(&g, &cy_shown).unwrap();
        bo.takes(&g, &[added]);
        cy.takes(&g, &ana.all_of(&g));
        let t = bo.core.telling(&g);
        assert_eq!(t.added(), [cy.id()]);
        assert!(t.two && t.keeps_current());
        assert!(bo.nothing_due(&g, true));
    }

    /// `hosts.md`, "An act that cannot be finished is finished later, by
    /// the same device". A yes given while the host cannot be reached is
    /// kept by the device it was given on, beside the space, through a
    /// restart. Once the list is set by anything else, an empty list on
    /// another device included, that is later than the yes: the device
    /// gives it up, and does not name the host.
    #[test]
    fn a_kept_yes_gives_way_to_a_list_set_after_it() {
        let [mut ana, mut bo, _, _] = four();
        bo.knows(&ana, "Ana");
        bo.hosts_at("203.0.113.5:7171");
        let bo_shown = [(bo.id(), "Bo".to_owned())];
        let g = ana.core.create_group("Choir", "Ana", &bo_shown).unwrap();
        let other = ana.core.create_group("Band", "Ana", &bo_shown).unwrap();
        for id in [&g, &other] {
            bo.takes(id, &ana.all_of(id));
        }
        let kept_at = |p: &Person, id: &SpaceId| p.core.spaces[id].kept_yes_at.exists();
        for id in [&g, &other] {
            // He joins among contacts with the host out of reach: an
            // empty list, and the yes kept here.
            assert!(!bo.core.telling(id).waiting);
            bo.says_reach(id, false);
            bo.core.keep_yes(id);
            let t = bo.core.telling(id);
            assert!(t.waiting && !t.shared && t.joined && kept_at(&bo, id));
            // nothing software does on its own is due meanwhile
            assert!(bo.nothing_due(id, true) && !t.sets_unasked());
        }
        // T2. A no set on another device at the same moment as the list
        // the yes was kept against, and not after it: the node holds two
        // lists, which is not what the yes was kept against, and one of
        // them is empty. The yes gives way, and the host is not named.
        let band = ana.core.create_group("Trio", "Ana", &bo_shown).unwrap();
        bo.takes(&band, &ana.all_of(&band));
        bo.says_reach(&band, false);
        bo.core.keep_yes(&band);
        assert!(bo.core.telling(&band).waiting);
        let against = bo.space(&band).heads();
        let no = relationship::set_reach(&bo.id(), &[]);
        bo.core
            .write_entry_concurrent(&band, &against, vec![no])
            .unwrap();
        let t = bo.core.telling(&band);
        assert!(t.two && !t.waiting && !t.shared && !t.sets_unasked());
        assert!(!kept_at(&bo, &band), "the note is still there");
        // It is on the device, not in the space or the account: a restart
        // keeps it, and nobody else has it.
        bo.restarts();
        assert!(bo.core.telling(&g).waiting && bo.core.telling(&other).waiting);
        ana.takes(&g, &bo.all_of(&g));
        assert!(!ana.core.telling(&g).waiting);

        // Another of his devices says no meanwhile: an empty list, set
        // after the yes was kept. The yes is given up, and stays so.
        bo.says_reach(&g, false);
        let t = bo.core.telling(&g);
        assert!(!t.waiting && !t.shared && !t.sets_unasked());
        assert!(!kept_at(&bo, &g), "the note is still there");
        bo.restarts();
        assert!(!bo.core.telling(&g).waiting);
        // In the other group the host comes back and is named: setting
        // the list ends the wait.
        assert!(bo.core.telling(&other).waiting);
        bo.says_reach(&other, true);
        let t = bo.core.telling(&other);
        assert!(t.shared && !t.waiting && !kept_at(&bo, &other));
        // A yes kept and then given up by the person: no more waiting.
        bo.says_reach(&g, false);
        bo.core.keep_yes(&g);
        assert!(bo.core.telling(&g).waiting);
        bo.core.drop_yes(&g);
        assert!(!bo.core.telling(&g).waiting && !kept_at(&bo, &g));
        // And leaving gives it up.
        bo.says_reach(&g, false);
        bo.core.keep_yes(&g);
        let ops = relationship::leave_ops(&bo.id());
        bo.core.write_entry(&g, ops).unwrap();
        assert!(!bo.core.telling(&g).waiting && !kept_at(&bo, &g));
    }

    /// D70 (`hosts.md`, "On its own, a device changes only its own
    /// entry"; `Core::own_entry_due`). A host keeps the entry that names
    /// it: a new token where the one there has gone, the address it has
    /// now, and taking itself out when it stops serving. It writes the
    /// others as it read them, each host once, in their places, one it
    /// has never heard of included, and never with a new token.
    #[test]
    fn a_device_writing_its_own_entry_writes_the_others_as_it_read_them() {
        use cardinal_space::grant::Endpoint;
        let [mut ana, mut bo, _, _] = four();
        bo.knows(&ana, "Ana");
        bo.hosts_at("203.0.113.5:7171");
        let own = *bo.core.keys.link.public_key().x25519();
        let bo_shown = [(bo.id(), "Bo".to_owned())];
        let g = ana.core.create_group("Choir", "Ana", &bo_shown).unwrap();
        bo.takes(&g, &ana.all_of(&g));
        let me = bo.id();
        let one = |host: [u8; 32], n: u8| relationship::Reach {
            endpoints: Vec::new(),
            host,
            token: [n; 16],
            extra: Default::default(),
        };
        let tokens =
            |list: &[relationship::Reach]| -> Vec<u8> { list.iter().map(|r| r.token[0]).collect() };
        // Two lists, set at the same moment by two devices, that each
        // gave his host a token: T1.
        let first = relationship::set_reach(&me, &[one([7; 32], 1), one(own, 2)]);
        let (a, _) = bo.core.write_entry(&g, vec![first]).unwrap();
        let second = relationship::set_reach(&me, &[one([8; 32], 3), one(own, 9)]);
        let (b, _) = bo
            .core
            .write_entry_concurrent(&g, &[a], vec![second])
            .unwrap();
        let dag = bo.space(&g).dag();
        let a_first = dag.position(&a) > dag.position(&b);
        let (read, named) = match a_first {
            true => (vec![1, 2, 3], 2),
            false => (vec![3, 9, 1], 9),
        };
        assert_eq!(tokens(&bo.core.reach_of(&g, &me)), read);
        // While the token it reads for itself is active nothing is due,
        // whether the other is or not.
        let all = |_: &[u8; 16]| true;
        let none: fn() -> [u8; 16] = || panic!("a token is active");
        assert!(bo.core.own_entry_due(&g, true, None, all, none).is_none());
        // That token has gone: its entry gets another, in its place, and
        // the others are as they were read.
        let gone = |t: &[u8; 16]| t[0] != named;
        let due = bo.core.own_entry_due(&g, true, None, gone, || [5; 16]);
        let renewed: Vec<u8> = read
            .iter()
            .map(|n| if *n == named { 5 } else { *n })
            .collect();
        assert_eq!(tokens(&due.expect("its token has gone")), renewed);
        // Its address changed: its entry alone says so.
        let at = [Endpoint::parse("198.51.100.7:7171").unwrap()];
        let due = bo.core.own_entry_due(&g, true, Some(&at), all, none);
        let due = due.expect("its address changed");
        assert_eq!(tokens(&due), read);
        for r in &due {
            assert_eq!(r.endpoints.is_empty(), r.host != own);
        }
        // Written, it is one list; and then nothing is due.
        let set = relationship::set_reach(&me, &due);
        bo.core.write_entry(&g, vec![set]).unwrap();
        assert_eq!(bo.space(&g).state().reach_values(&me, 1).len(), 1);
        assert!(bo
            .core
            .own_entry_due(&g, true, Some(&at), all, none)
            .is_none());
        // A device that is no host and is not named has nothing to do
        // there, whatever it thinks of the hosts that are.
        assert!(ana.core.own_entry_due(&g, false, None, all, none).is_none());

        // It stops serving. While only its account says so, or only its
        // setting, it waits; once both do it takes itself out, and the
        // two it has never heard of stay where they were.
        assert!(bo.core.own_entry_due(&g, false, None, all, none).is_none());
        bo.hosts_no_longer();
        let due = bo.core.own_entry_due(&g, false, None, all, none);
        let kept: Vec<u8> = read.iter().copied().filter(|n| *n != named).collect();
        let due = due.expect("it is left in");
        assert_eq!(tokens(&due), kept);
        let set = relationship::set_reach(&me, &due);
        bo.core.write_entry(&g, vec![set]).unwrap();
        assert!(bo.nothing_due(&g, false) && bo.nothing_due(&g, true));
        // The tokens it gave there are still known for what they are.
        assert_eq!(bo.core.space_of_token(&[named; 16]), Some(g));
        // Where the list names nobody, nothing is kept current.
        let no = relationship::set_reach(&me, &[]);
        bo.core.write_entry(&g, vec![no]).unwrap();
        bo.hosts_at("203.0.113.5:7171");
        assert!(bo.nothing_due(&g, true));
    }

    /// D68, D75 (`hosts.md#telling-others-where-to-reach-you`). Among
    /// contacts a host names itself wherever the person has not said no:
    /// in a relationship, to a list never set, or emptied with no no
    /// recorded, as by mistake; and in a group of contacts alike. A no in
    /// the account stops it. Not while the contact is refused.
    #[test]
    fn a_relationship_names_a_host_taken_up_later() {
        let (mut ana, mut bo) = (Person::new(), Person::new());
        ana.meets(&bo);
        bo.meets(&ana);
        let (rel, genesis) = ana.core.create_relationship(&bo.id()).unwrap();
        bo.core.accept_relationship(&genesis, &ana.id()).unwrap();
        bo.says(&rel, "hello");
        // Until the contact is on record there is nobody known to be one.
        assert!(!bo.core.telling(&rel).sets_unasked());
        use cardinal_space::account::Regard;
        let account = bo.core.account_id().unwrap();
        let contact = account::create_contact(&ana.id(), "Ana", &rel, Regard::default());
        bo.core.write_entry(&account, vec![contact]).unwrap();
        // With no host there is nothing to say, and nothing is written.
        let t = bo.core.telling(&rel);
        assert!(t.relationship && t.joined && !t.set && t.who.is_empty());
        assert!(t.sets_unasked() && !t.worth_saying(0) && !t.ask());
        // He takes up a host: it is named there, unasked. P2: a device
        // that cannot reach the host has nothing to add, and waits.
        bo.hosts_at("203.0.113.5:7171");
        let t = bo.core.telling(&rel);
        assert!(t.unnamed == 1 && t.sets_unasked() && !t.ask());
        assert!(!t.worth_saying(0) && t.worth_saying(1));
        bo.says_reach(&rel, true);
        let t = bo.core.telling(&rel);
        assert!(t.shared && t.unnamed == 0 && !t.sets_unasked() && t.keeps_current());
        // A list emptied with no no recorded fills itself again.
        let empty = relationship::set_reach(&bo.id(), &[]);
        bo.core.write_entry(&rel, vec![empty]).unwrap();
        assert!(bo.core.telling(&rel).sets_unasked());
        // A no recorded stops it.
        bo.says_reach(&rel, false);
        let t = bo.core.telling(&rel);
        assert!(t.said_no && !t.sets_unasked());
        // In a group of contacts alike, with the same no.
        let bo_shown = [(bo.id(), "Bo".to_owned())];
        let g = ana.core.create_group("Choir", "Ana", &bo_shown).unwrap();
        bo.takes(&g, &ana.all_of(&g));
        let empty = relationship::set_reach(&bo.id(), &[]);
        bo.core.write_entry(&g, vec![empty]).unwrap();
        let t = bo.core.telling(&g);
        assert!(!t.relationship && t.who.is_empty() && t.unnamed == 1);
        assert!(t.sets_unasked());
        bo.says_reach(&g, false);
        assert!(!bo.core.telling(&g).sets_unasked());
        // Refused, Ana is no contact: nothing is set for her.
        bo.says_reach(&rel, true);
        let empty = relationship::set_reach(&bo.id(), &[]);
        bo.core.write_entry(&rel, vec![empty]).unwrap();
        assert!(bo.core.telling(&rel).sets_unasked());
        let node = bo.core.contacts()[0].node;
        let refuse = account::set_field(node, account::REFUSED, true);
        bo.core.write_entry(&account, vec![refuse]).unwrap();
        assert!(!bo.core.telling(&rel).sets_unasked());
    }

    impl Person {
        /// Another device of this person's, added to their identity with
        /// the key of their recovery words, with their account as it is
        /// now. It is a device and no host.
        fn second_device(&mut self) -> Person {
            let dir = tempfile::tempdir().unwrap();
            let paths = Paths::at(dir.path());
            let keys = Arc::new(Keys::load_or_create(&paths.device_key()).unwrap());
            let mut core = Core::load(&paths, keys).unwrap();
            let ident = self.core.identity.as_ref().unwrap();
            let all = self.log();
            let genesis = IdentityEntry::decode(&all[0]).unwrap();
            let mut log = IdentityLog::from_genesis(genesis).unwrap();
            for e in &all[1..] {
                log.insert_bytes(e).unwrap();
            }
            let request = core
                .keys
                .device
                .request(&self.id(), cardinal_identity::Power::Admin);
            let added = log
                .add_key(&self.root, &request, ident.enc.first())
                .unwrap();
            let added = added.encode();
            self.core.ingest_identity(&[added], None).unwrap();
            let joined = core.ingest_identity(&self.log(), Some(self.id())).unwrap();
            assert!(joined.joined);
            let account = self.core.account_id().unwrap();
            core.ingest_space(account, &self.all_of(&account)).unwrap();
            assert_eq!(core.account_id(), Some(account));
            let root = cardinal_crypto::SigningKey::from_seed(&self.root.seed());
            let mut second = Person {
                _dir: dir,
                core,
                root,
            };
            for (id, log) in self.others() {
                second.core.ingest_other(id, &log).unwrap();
            }
            second
        }

        /// The logs of the other people this device holds.
        fn others(&self) -> Vec<([u8; 32], Vec<Vec<u8>>)> {
            let others = self.core.others.iter();
            others
                .map(|(id, o)| (*id, o.log.entries().map(|e| e.encode()).collect()))
                .collect()
        }

        /// Whether nothing is due for this device's own entry in a space
        /// (`Core::own_entry_due`), with every token it gave still active.
        fn nothing_due(&self, space: &SpaceId, host: bool) -> bool {
            let fresh: fn() -> [u8; 16] = || panic!("a token is active");
            let due = self.core.own_entry_due(space, host, None, |_| true, fresh);
            due.is_none()
        }

        /// What a device does to its person's list in a space on its own,
        /// with every host of theirs in reach and every token given still
        /// active (`mailbox::write_reach`, `mailbox::keep_own_entry`).
        /// Says whether it wrote.
        fn looks(&mut self, space: &SpaceId, host: bool) -> bool {
            let me = self.id();
            let fresh = cardinal_crypto::random_bytes::<16>;
            let due = self.core.own_entry_due(space, host, None, |_| true, fresh);
            if let Some(list) = due {
                let set = relationship::set_reach(&me, &list);
                self.core.write_entry(space, vec![set]).unwrap();
                return true;
            }
            let t = self.core.telling(space);
            if t.sets_unasked() && t.own_unnamed {
                let mut list = self.core.reach_of(space, &me);
                let (grant, _) = self.core.mailboxes().remove(0);
                list.push(relationship::Reach {
                    endpoints: grant.endpoints,
                    host: *grant.link_key.x25519(),
                    token: cardinal_crypto::random_bytes(),
                    extra: Default::default(),
                });
                let set = relationship::set_reach(&me, &list);
                self.core.write_entry(space, vec![set]).unwrap();
                return true;
            }
            false
        }
    }

    /// R2, D70 (`hosts.md`, "On its own, a device changes only its own
    /// entry"). A host stops serving and starts again. Another device of
    /// its person's has heard of the stop and not of the start, and holds
    /// the relationship in full. It judged the host by its own account,
    /// took it out, the host put itself back with a new token, and so on
    /// for as long as the account was behind. Nothing a device does on its
    /// own touches another's entry: the two come to rest with the host
    /// listed.
    #[test]
    fn a_device_that_heard_only_of_a_hosts_stop_leaves_it_listed() {
        let (mut ana, mut bo) = (Person::new(), Person::new());
        ana.meets(&bo);
        bo.meets(&ana);
        let (rel, genesis) = ana.core.create_relationship(&bo.id()).unwrap();
        bo.core.accept_relationship(&genesis, &ana.id()).unwrap();
        use cardinal_space::account::Regard;
        let account = ana.core.account_id().unwrap();
        let contact = account::create_contact(&bo.id(), "Bo", &rel, Regard::default());
        ana.core.write_entry(&account, vec![contact]).unwrap();
        let mut phone = ana.second_device();
        let me = ana.id();
        let own = *ana.core.keys.link.public_key().x25519();
        // Her desktop is a host, and the relationship names it.
        ana.hosts_at("203.0.113.5:7171");
        assert!(ana.looks(&rel, true));
        assert_eq!(ana.core.reach_of(&rel, &me).len(), 1);
        // It stops, and takes itself out. The phone hears of that.
        ana.hosts_no_longer();
        assert!(ana.looks(&rel, false));
        assert!(ana.core.reach_of(&rel, &me).is_empty());
        phone.takes(&account, &ana.all_of(&account));
        assert!(phone.core.mailboxes().is_empty());
        // It starts again, and puts itself back. Of that the phone has
        // the relationship, and not the account.
        ana.hosts_at("203.0.113.5:7171");
        assert!(ana.looks(&rel, true));
        phone.takes(&rel, &ana.all_of(&rel));
        assert_eq!(phone.core.reach_of(&rel, &me).len(), 1);
        // Each looks in turn, and has what the other wrote.
        let mut wrote = 0;
        for round in 0..6 {
            let p = phone.looks(&rel, false);
            ana.takes(&rel, &phone.all_of(&rel));
            let a = ana.looks(&rel, true);
            phone.takes(&rel, &ana.all_of(&rel));
            if !p && !a {
                break;
            }
            wrote = round + 1;
        }
        assert_eq!(wrote, 0, "they wrote for {wrote} rounds");
        // The phone has a host it does not think is one: that is not its
        // to judge, and not its to add either.
        let t = phone.core.telling(&rel);
        assert!(t.shared && !t.hosted && !t.sets_unasked());
        for p in [&ana, &phone] {
            let named: Vec<[u8; 32]> = p.core.reach_of(&rel, &me).iter().map(|r| r.host).collect();
            assert_eq!(named, [own]);
        }
    }

    /// R6 (`hosts.md`, "An act that cannot be finished is finished later";
    /// D69). A yes is kept while the host is out of reach: here the yes
    /// nobody was asked for, of whoever made a group among contacts.
    /// Someone who is not a contact is added before it is finished. The
    /// entry that names the hosts has their addition in its past, and
    /// they were taken for present at the yes: nobody asked the person,
    /// and nobody told them. Whoever came since the yes was kept and is
    /// no contact is told of.
    #[test]
    fn whoever_came_while_a_yes_was_kept_is_told_of() {
        let [mut ana, bo, cy, dee] = four();
        ana.knows(&bo, "Bo");
        ana.knows(&dee, "Dee");
        ana.hosts_at("203.0.113.5:7171");
        let bo_shown = [(bo.id(), "Bo".to_owned())];
        let g = ana.core.create_group("Choir", "Ana", &bo_shown).unwrap();
        // Her joining, among contacts, with the host out of reach.
        ana.says_reach(&g, false);
        ana.core.keep_yes(&g);
        assert!(ana.core.telling(&g).waiting);
        // Cy, a stranger, and Dee, a contact, are added meanwhile.
        let more = [(cy.id(), "Cy".to_owned()), (dee.id(), "Dee".to_owned())];
        ana.core.add_to_group(&g, &more).unwrap();
        let t = ana.core.telling(&g);
        assert!(t.waiting && t.added().is_empty());
        // The host is back, and the yes is finished.
        ana.says_reach(&g, true);
        let t = ana.core.telling(&g);
        assert!(t.shared && !t.waiting);
        assert_eq!(t.added(), [cy.id()], "a stranger is not told of");
        // It is this device's note, and a restart keeps it.
        ana.restarts();
        assert_eq!(ana.core.telling(&g).added(), [cy.id()]);
        // Told, she is told no more.
        ana.core.told_of_all(&g);
        assert!(ana.core.telling(&g).added().is_empty());

        // A yes the person gave at once, with the same people there, has
        // nobody to tell of: whoever was there is whom they said it to.
        let [mut ana, bo, cy, _] = four();
        ana.knows(&bo, "Bo");
        ana.hosts_at("203.0.113.5:7171");
        let both = [(bo.id(), "Bo".to_owned()), (cy.id(), "Cy".to_owned())];
        let g = ana.core.create_group("Choir", "Ana", &both).unwrap();
        ana.says_reach(&g, false);
        ana.core.keep_yes(&g);
        ana.says_reach(&g, true);
        assert!(ana.core.telling(&g).added().is_empty());
    }

    /// D69 (`hosts.md`, "A yes is to the space, and to whoever it comes to
    /// hold"). When someone who is not the person's contact is added to a
    /// space where their reach node names their hosts, they are told, and
    /// offered to stop. Nothing waits for them: the list is kept current
    /// as before. Whom they have been told of is this device's own note,
    /// and setting the list again, as for an address that changed, does
    /// not stand for it.
    #[test]
    fn whoever_is_added_where_hosts_are_named_is_told_of() {
        let [mut ana, mut bo, mut cy, mut dee] = four();
        bo.knows(&ana, "Ana");
        bo.hosts_at("203.0.113.5:7171");
        let bo_shown = [(bo.id(), "Bo".to_owned())];
        let g = ana
            .core
            .create_group("Garden club", "Ana", &bo_shown)
            .unwrap();
        bo.takes(&g, &ana.all_of(&g));
        // Among contacts there is nothing to ask: joining names his host.
        assert!(!bo.core.telling(&g).ask());
        let said = bo.says_reach(&g, true);
        ana.takes(&g, &[said]);
        let t = bo.core.telling(&g);
        assert!(t.shared && t.added().is_empty() && t.keeps_current());

        // Ana adds Cy, whom Bo does not know. Cy reads what is there.
        let cy_shown = [(cy.id(), "Cy".to_owned())];
        let added = ana.core.add_to_group(&g, &cy_shown).unwrap();
        bo.takes(&g, std::slice::from_ref(&added));
        cy.takes(&g, &ana.all_of(&g));
        assert_eq!(relationship::reach_of(cy.space(&g), &bo.id()).len(), 1);
        let t = bo.core.telling(&g);
        assert_eq!(t.added(), [cy.id()]);
        // Nothing waits for him: what the list names is kept current,
        // and nothing asks him as if it were not yet shared.
        assert!(t.keeps_current() && !t.ask() && !t.sets_unasked());
        let listed = crate::groups::list_of_by_name(&bo.core);
        let reach = &listed["groups"][0]["reach"];
        assert_eq!(reach["added"], serde_json::json!(["Cy"]), "{listed}");
        assert_eq!(reach["shared"], true);

        // The list is set again, as his host does for a new token. He
        // has still not been told of Cy, here or after a restart.
        let again = bo.says_reach(&g, true);
        ana.takes(&g, &[again]);
        assert_eq!(bo.core.telling(&g).added(), [cy.id()]);
        bo.restarts();
        assert_eq!(bo.core.telling(&g).added(), [cy.id()]);
        // He is told, on this device, which notes it: beside the space,
        // not in it.
        let entries = bo.space(&g).dag().len();
        bo.core.told_of_all(&g);
        let t = bo.core.telling(&g);
        assert!(t.added().is_empty() && t.keeps_current() && t.shared);
        assert_eq!(t.who, [cy.id()]);
        assert_eq!(bo.space(&g).dag().len(), entries);
        bo.restarts();
        assert!(bo.core.telling(&g).added().is_empty());

        // Dee is added, and this time he empties it: nobody is left to
        // tell of, and Dee's being there is no news.
        let dee_shown = [(dee.id(), "Dee".to_owned())];
        let added = ana.core.add_to_group(&g, &dee_shown).unwrap();
        bo.takes(&g, &[added]);
        assert_eq!(bo.core.telling(&g).added(), [dee.id()]);
        bo.says_reach(&g, false);
        let t = bo.core.telling(&g);
        assert!(t.added().is_empty() && !t.shared && !t.ask());
        dee.takes(&g, &ana.all_of(&g));
        dee.takes(&g, &bo.all_of(&g));
        assert!(relationship::reach_of(dee.space(&g), &bo.id()).is_empty());
        // He shares again, with Cy and Dee there: they did not come while
        // it was named, on this device or any other of his.
        bo.says_reach(&g, true);
        let t = bo.core.telling(&g);
        assert!(t.shared && t.added().is_empty());

        // A contact who is added is nobody to tell of.
        let [mut eve, mut fay, mut gus, _] = four();
        fay.knows(&eve, "Eve");
        fay.knows(&gus, "Gus");
        fay.hosts_at("203.0.113.7:7171");
        let fay_shown = [(fay.id(), "Fay".to_owned())];
        let h = eve.core.create_group("Choir", "Eve", &fay_shown).unwrap();
        fay.takes(&h, &eve.all_of(&h));
        fay.says_reach(&h, true);
        let gus_shown = [(gus.id(), "Gus".to_owned())];
        let added = eve.core.add_to_group(&h, &gus_shown).unwrap();
        fay.takes(&h, &[added]);
        gus.takes(&h, &eve.all_of(&h));
        let t = fay.core.telling(&h);
        assert!(t.added().is_empty() && t.keeps_current());
    }

    /// D68 (`hosts.md`, "When the person refuses someone who is already a
    /// member of such a space"). Software asks as part of refusing, on the
    /// device they refuse on, and nothing tracks it afterwards: whoever is
    /// refused is not listed as someone added, and what the list names is
    /// still kept current. The relationship with them is not asked about.
    #[test]
    fn refusing_someone_who_is_there_is_asked_about_then_and_not_tracked() {
        use cardinal_space::account;
        let [mut ana, mut bo, cy, dee] = four();
        bo.knows(&ana, "Ana");
        bo.knows(&cy, "Cy");
        bo.hosts_at("203.0.113.5:7171");
        let both = [(bo.id(), "Bo".to_owned()), (cy.id(), "Cy".to_owned())];
        let g = ana.core.create_group("Garden club", "Ana", &both).unwrap();
        let bo_shown = [(bo.id(), "Bo".to_owned())];
        let quiet = ana.core.create_group("Choir", "Ana", &bo_shown).unwrap();
        let kept = ana.core.create_group("Band", "Ana", &both).unwrap();
        for id in [&g, &quiet, &kept] {
            bo.takes(id, &ana.all_of(id));
        }
        // Among contacts nothing is asked. He shares in two of the three.
        assert!(!bo.core.telling(&g).ask());
        bo.says_reach(&g, true);
        bo.says_reach(&quiet, true);
        bo.says_reach(&kept, false);
        let t = bo.core.telling(&g);
        assert!(t.shared && t.added().is_empty() && t.keeps_current());
        // What refusing Cy asks about: the group Cy is in where the host
        // is named. Not the one Cy is not in, nor the one that names none.
        assert_eq!(bo.core.groups_naming_hosts_to(&cy.id()), [g]);
        assert!(bo.core.groups_naming_hosts_to(&dee.id()).is_empty());

        // He refuses Cy, who is there and reads it.
        let account = bo.core.account_id().unwrap();
        let node = |p: &Person, who: [u8; 32]| {
            let all = p.core.contacts().into_iter();
            all.filter(|c| c.identity == who)
                .map(|c| c.node)
                .next()
                .unwrap()
        };
        let refuse = account::set_field(node(&bo, cy.id()), account::REFUSED, true);
        bo.core.write_entry(&account, vec![refuse]).unwrap();
        // Cy is no contact now, and learns what the list says. Nobody
        // came, so nobody is listed as added, and nothing waits.
        let t = bo.core.telling(&g);
        assert_eq!(t.who, [cy.id()]);
        assert!(t.added().is_empty() && t.late.is_empty());
        assert!(t.keeps_current() && !t.ask() && !t.sets_unasked() && !t.empties_unasked());
        let listed = crate::groups::list_of_by_name(&bo.core);
        let of = |name: &str| {
            let all = listed["groups"].as_array().unwrap().iter();
            let mut found = all
                .filter(|x| x["name"] == name)
                .map(|x| x["reach"].clone());
            found.next().unwrap()
        };
        assert_eq!(
            of("Garden club")["added"],
            serde_json::json!([]),
            "{listed}"
        );
        assert_eq!(of("Garden club")["shared"], true);
        assert_eq!(bo.core.groups_naming_hosts_to(&cy.id()), [g]);
        // His answer, as for anyone: the list, as it was or empty.
        bo.says_reach(&g, false);
        assert!(bo.core.groups_naming_hosts_to(&cy.id()).is_empty());
        assert!(!bo.core.telling(&g).shared);
    }

    /// P4 (`spaces.md#holding-a-space`). Being added is an offer. Whatever
    /// becomes due, a device writes nothing in a space its person has not
    /// accepted, or has declined: an entry there would be their
    /// acceptance. Here a new epoch is due everywhere, as it is when one
    /// of the person's devices is removed.
    #[test]
    fn nothing_is_written_in_a_space_that_was_only_offered() {
        let [mut ana, mut bo, _, _] = four();
        bo.knows(&ana, "Ana");
        let bo_shown = [(bo.id(), "Bo".to_owned())];
        let offered = ana.core.create_group("Choir", "Ana", &bo_shown).unwrap();
        let declined = ana.core.create_group("Club", "Ana", &bo_shown).unwrap();
        let joined = ana.core.create_group("Band", "Ana", &bo_shown).unwrap();
        for g in [&offered, &declined, &joined] {
            bo.takes(g, &ana.all_of(g));
        }
        let account = bo.core.account_id().unwrap();
        let no = cardinal_space::account::create_declined(&declined, "Club");
        bo.core.write_entry(&account, vec![no]).unwrap();
        bo.says_reach(&joined, false);
        let me = bo.id();
        let entries = |p: &Person, g: &SpaceId| p.space(g).dag().len();
        let before = [&offered, &declined, &joined].map(|g| entries(&bo, g));

        let moved = bo.changes_key();
        let took = bo.core.ingest_identity(std::slice::from_ref(&moved), None);
        assert!(took.unwrap().changed);
        let spaces: Vec<SpaceId> = bo.core.spaces.keys().copied().collect();
        for space in &spaces {
            bo.core.rotate_if_due(space).unwrap();
        }
        let after = [&offered, &declined, &joined].map(|g| entries(&bo, g));
        // A new epoch where he is, and nothing where he was only asked.
        assert_eq!(after, [before[0], before[1], before[2] + 1]);
        assert!(bo.began_an_epoch(&joined));
        assert!(!bo.space(&offered).accepted_by(&me));
        assert!(!bo.space(&declined).accepted_by(&me));
        let listed = crate::groups::list_of_by_name(&bo.core);
        let names = |k: &str| -> Vec<String> {
            let all = listed[k].as_array().cloned().unwrap_or_default();
            all.iter()
                .map(|g| g["name"].as_str().unwrap().to_owned())
                .collect()
        };
        assert_eq!(names("groups"), ["Band"], "{listed}");
        assert_eq!(names("offers"), ["Choir"], "{listed}");
        // His own spaces moved on with the rest.
        assert!(bo.began_an_epoch(&account));
    }

    /// P3 (`spaces.md#members-and-roles`), D68 (`profiles.md#reach`).
    /// Leaving empties the reach node in the entry that leaves. If another
    /// of the person's devices set it at the same moment, the node holds
    /// both lists, and the empty one wins: nobody reads a host from it,
    /// with nothing more written.
    #[test]
    fn a_reach_node_set_beside_leaving_names_no_host() {
        let [mut ana, mut bo, _, _] = four();
        bo.knows(&ana, "Ana");
        bo.hosts_at("203.0.113.5:7171");
        let bo_shown = [(bo.id(), "Bo".to_owned())];
        let g = ana.core.create_group("Choir", "Ana", &bo_shown).unwrap();
        bo.takes(&g, &ana.all_of(&g));
        bo.says_reach(&g, true);
        let me = bo.id();
        // He leaves on one device, and another, which has not heard,
        // sets the reach node.
        let (left, _) = bo
            .core
            .write_entry(&g, relationship::leave_ops(&me))
            .unwrap();
        let reach = relationship::Reach {
            endpoints: Vec::new(),
            host: [9; 32],
            token: cardinal_crypto::random_bytes(),
            extra: Default::default(),
        };
        let set = relationship::set_reach(&me, &[reach]);
        bo.core
            .write_entry_concurrent(&g, &[left], vec![set])
            .unwrap();
        ana.takes(&g, &bo.all_of(&g));
        assert!(ana.space(&g).has_left(&me));
        assert_eq!(ana.space(&g).state().reach_values(&me, 1).len(), 2);
        assert!(relationship::reach_of(ana.space(&g), &me).is_empty());
        let t = bo.core.telling(&g);
        assert!(!t.shared && !t.joined);
        assert!(!t.sets_unasked() && !t.keeps_current());
    }

    /// P5 (`hosts.md`, "Whoever is added later"). Someone who had left and
    /// is added again has been added: they read where the person's hosts
    /// are from then on, and the person is told of them, though an earlier
    /// addition of theirs came before the reach node was set.
    #[test]
    fn someone_who_left_and_is_added_again_is_told_of() {
        let [mut ana, mut bo, mut cy, _] = four();
        bo.knows(&ana, "Ana");
        bo.hosts_at("203.0.113.5:7171");
        // Cy, whom Bo does not know, is in the group, and leaves it.
        let cy_shown = [(cy.id(), "Cy".to_owned())];
        let g = ana.core.create_group("Choir", "Ana", &cy_shown).unwrap();
        cy.takes(&g, &ana.all_of(&g));
        let joined = cy.says_reach(&g, false);
        ana.takes(&g, &[joined]);
        let (_, gone) = cy
            .core
            .write_entry(&g, relationship::leave_ops(&cy.id()))
            .unwrap();
        ana.takes(&g, &[gone]);
        // Bo is added. Everyone there is his contact, and his host is
        // named without asking.
        let bo_shown = [(bo.id(), "Bo".to_owned())];
        ana.core.add_to_group(&g, &bo_shown).unwrap();
        bo.takes(&g, &ana.all_of(&g));
        let t = bo.core.telling(&g);
        assert!(t.who.is_empty() && !t.ask());
        let said = bo.says_reach(&g, true);
        ana.takes(&g, &[said]);
        assert!(bo.core.telling(&g).added().is_empty());
        // Cy is added again, and reads it.
        let again = ana.core.add_to_group(&g, &cy_shown).unwrap();
        bo.takes(&g, &[again]);
        let t = bo.core.telling(&g);
        assert_eq!(t.who, [cy.id()]);
        assert_eq!(t.added(), [cy.id()], "he is not told that Cy is back");
        assert!(t.keeps_current());
        let listed = crate::groups::list_of_by_name(&bo.core);
        assert_eq!(
            listed["groups"][0]["reach"]["added"],
            serde_json::json!(["Cy"])
        );
        // Told of Cy, he is told again if Cy leaves and comes back.
        bo.core.told_of_all(&g);
        assert!(bo.core.telling(&g).added().is_empty());
        cy.takes(&g, &ana.all_of(&g));
        cy.says_reach(&g, false);
        let (_, gone) = cy
            .core
            .write_entry(&g, relationship::leave_ops(&cy.id()))
            .unwrap();
        ana.takes(&g, &cy.all_of(&g));
        bo.takes(&g, &[gone]);
        assert!(bo.core.telling(&g).added().is_empty());
        let again = ana.core.add_to_group(&g, &cy_shown).unwrap();
        bo.takes(&g, &ana.all_of(&g));
        let _ = again;
        assert_eq!(bo.core.telling(&g).added(), [cy.id()]);
    }

    /// P13 (`spaces.md#holding-a-space`). An offer is shown as coming from
    /// whoever added the person, not from whoever made the space: "Bo
    /// added you", under the name this person has for Bo.
    #[test]
    fn an_offer_comes_from_whoever_added_the_person() {
        let [ana, mut bo, mut cy, _] = four();
        cy.knows(&bo, "Bo");
        let roles = [(ana.id(), OWNER), (bo.id(), cardinal_space::entry::ADMIN)];
        let genesis = ana.genesis(cardinal_space::group::GROUP, &roles, &bo);
        let g = bo.space_of(&genesis);
        bo.core.ingest_space(g, &[genesis]).unwrap();
        bo.says_reach(&g, false);
        let cy_shown = [(cy.id(), "Cy".to_owned())];
        bo.core.add_to_group(&g, &cy_shown).unwrap();
        cy.takes(&g, &bo.all_of(&g));
        assert_eq!(cy.space(&g).creator(), ana.id());
        let listed = crate::groups::list_of_by_name(&cy.core);
        assert_eq!(listed["offers"][0]["from"], "Bo", "{listed}");
        // Whom the genesis names, its author added.
        let listed = crate::groups::list_of_by_name(&bo.core);
        assert_eq!(
            listed["groups"].as_array().map(Vec::len),
            Some(1),
            "{listed}"
        );
        assert_eq!(bo.space(&g).added_by(&bo.id()), Some(ana.id()));
        assert_eq!(cy.space(&g).added_by(&cy.id()), Some(bo.id()));
        assert_eq!(cy.space(&g).added_by(&[9; 32]), None);
    }

    /// P14. A write too large for one entry is cut into several. Where a
    /// new epoch is due, the first of them starts it, and the rest are
    /// written under it: it used to be due again for each.
    #[test]
    fn a_write_cut_into_entries_starts_one_epoch() {
        let [mut ana, mut bo, _, _] = four();
        let bo_shown = [(bo.id(), "Bo".to_owned())];
        let g = ana.core.create_group("Choir", "Ana", &bo_shown).unwrap();
        bo.takes(&g, &ana.all_of(&g));
        let joined = bo.says_reach(&g, false);
        ana.takes(&g, &[joined]);
        let (_, gone) = bo
            .core
            .write_entry(&g, relationship::leave_ops(&bo.id()))
            .unwrap();
        ana.takes(&g, &[gone]);
        assert!(ana.space(&g).left_since_epoch());
        let name = "n".repeat(1000);
        let much = 3 * MAX_ENTRY_OPS_BYTES / 1000;
        let ops: Vec<SpaceOp> = (0..much)
            .map(|k| {
                SpaceOp::create(
                    NodeKind::Uint(77),
                    ROOT,
                    &format!("{k}{name}"),
                    Record::new(),
                )
            })
            .collect();
        let written = ana.core.write(&g, ops).unwrap();
        assert!(written.len() >= 3);
        let sp = ana.space(&g);
        let began = |id: &EntryId| sp.entry(id).is_some_and(|e| e.starts_epoch());
        let epochs = written.iter().filter(|(id, _)| began(id)).count();
        assert!(began(&written[0].0));
        assert_eq!(epochs, 1, "an epoch for each of {} entries", written.len());
        assert!(written.iter().all(|(id, _)| sp.state().is_accepted(id)));
    }

    /// P14. What a contact may fetch from here takes in the groups the two
    /// are in. A group this person was only offered is not one: nothing in
    /// it is theirs to serve, and whoever made it chose what it names.
    #[test]
    fn a_group_that_was_only_offered_serves_nothing() {
        let [mut ana, mut bo, _, _] = four();
        bo.knows(&ana, "Ana");
        let bo_shown = [(bo.id(), "Bo".to_owned())];
        let offered = ana.core.create_group("Choir", "Ana", &bo_shown).unwrap();
        let joined = ana.core.create_group("Band", "Ana", &bo_shown).unwrap();
        for g in [&offered, &joined] {
            bo.takes(g, &ana.all_of(g));
        }
        bo.says_reach(&joined, false);
        assert_eq!(bo.core.groups_shared_with(&ana.id()), [joined]);
        // nor one he has left
        bo.core
            .write_entry(&joined, relationship::leave_ops(&bo.id()))
            .unwrap();
        assert!(bo.core.groups_shared_with(&ana.id()).is_empty());
    }

    /// D68 (`interface.md`, `group-reach`). A yes given while there was no host
    /// to name is not kept: nothing records it. Once there is a host it is
    /// named nowhere until the person says where, and nothing asks as if
    /// they had not answered: their list is set, and empty.
    #[test]
    fn a_yes_with_no_host_is_not_kept() {
        let [mut ana, mut bo, mut cy, _] = four();
        bo.knows(&ana, "Ana");
        let bo_shown = [(bo.id(), "Bo".to_owned())];
        let g = ana
            .core
            .create_group("Garden club", "Ana", &bo_shown)
            .unwrap();
        bo.takes(&g, &ana.all_of(&g));
        // He joins among contacts with no host: an empty list.
        assert!(bo.core.telling(&g).joins_sharing(None));
        bo.says_reach(&g, false);
        let cy_shown = [(cy.id(), "Cy".to_owned())];
        let added = ana.core.add_to_group(&g, &cy_shown).unwrap();
        bo.takes(&g, &[added]);
        cy.takes(&g, &ana.all_of(&g));
        bo.hosts_at("203.0.113.5:7171");
        let t = bo.core.telling(&g);
        // Cy came while the list named no host: there is nobody to tell
        // of.
        assert!(t.added().is_empty() && t.late.is_empty());
        assert!(!t.ask() && !t.sets_unasked() && !t.keeps_current());
        // He says so, with Cy there: it is named, and Cy did not come
        // while it was.
        bo.says_reach(&g, true);
        let t = bo.core.telling(&g);
        assert!(t.shared && !t.ask() && t.added().is_empty() && t.late.is_empty());
    }

    /// `spaces.md#members-and-roles`: the entry that carries `leave` also
    /// sets its author's reach node to an empty list, so that the space
    /// stops naming their hosts to whoever is in it or comes to it later.
    #[test]
    fn leaving_empties_the_reach_node() {
        let [mut ana, mut bo, mut cy, _] = four();
        let bo_shown = [(bo.id(), "Bo".to_owned())];
        let g = ana
            .core
            .create_group("Garden club", "Ana", &bo_shown)
            .unwrap();
        bo.takes(&g, &ana.all_of(&g));
        let said = bo.says_reach(&g, true);
        ana.takes(&g, &[said]);
        assert_eq!(relationship::reach_of(ana.space(&g), &bo.id()).len(), 1);
        let ops = relationship::leave_ops(&bo.id());
        let (leave, gone) = bo.core.write_entry(&g, ops).unwrap();
        ana.takes(&g, &[gone]);
        for who in [&ana, &bo] {
            let sp = who.space(&g);
            assert!(sp.validity().is_valid(&leave) && sp.state().is_accepted(&leave));
            assert!(sp.has_left(&bo.id()));
            assert!(relationship::reach_of(sp, &bo.id()).is_empty());
            // it is set, to nothing: not as if it had never been
            assert!(relationship::reach_is_set(sp.state(), &bo.id()));
        }
        // Someone who comes later reads no host of his in what stands.
        let cy_shown = [(cy.id(), "Cy".to_owned())];
        ana.core.add_to_group(&g, &cy_shown).unwrap();
        cy.takes(&g, &ana.all_of(&g));
        assert!(relationship::reach_of(cy.space(&g), &bo.id()).is_empty());
    }

    impl Person {
        /// This person's recovery words are used twice, each time without
        /// knowing of the other: nobody can say whose hands their keys are
        /// in, and whoever holds both entries knows them to be frozen.
        fn recovers_twice(&self) -> Vec<Vec<u8>> {
            use cardinal_identity::entry::add_key_proof;
            use cardinal_identity::{EntryBuilder, IdentityOp, Power};
            let id = self.id();
            (0..2)
                .map(|_| {
                    let next = cardinal_crypto::RecoveryPhrase::generate();
                    let key = next.root_signing_key();
                    let proof = add_key_proof(&key, &id, Power::Root, None);
                    let recovery = next.recovery_key_pair();
                    EntryBuilder::new(id, &[id])
                        .op(IdentityOp::add_key(
                            key.public_key(),
                            Power::Root,
                            None,
                            Some(proof),
                            Some(recovery.public_key()),
                        ))
                        .op(IdentityOp::remove_key(self.root.public_key()))
                        .sign(&self.root)
                        .unwrap()
                        .encode()
                })
                .collect()
        }

        /// Starts a new epoch wrapped for `everyone`, whatever is due.
        fn begins_an_epoch(&mut self, space: &SpaceId, everyone: &[HybridPublicKey]) -> Vec<u8> {
            let ident = self.core.identity.as_ref().unwrap();
            let h = self.core.spaces.get_mut(space).unwrap();
            let to: Vec<&HybridPublicKey> = everyone.iter().collect();
            let space = h.space.as_mut().unwrap();
            let signing = &self.core.keys.device.signing;
            let (sealed, _) = space
                .rotate(&ident.log, signing, &to, vec![], Some(now_ms()))
                .unwrap();
            sealed.encode()
        }
    }

    #[test]
    fn someone_frozen_is_left_out_of_the_next_key() {
        let mut p = [Person::new(), Person::new(), Person::new()];
        for i in 0..3 {
            for j in 0..3 {
                if i != j {
                    let (log, id) = (p[j].log(), p[j].id());
                    p[i].core.ingest_other(id, &log).unwrap();
                }
            }
        }
        let [mut ana, mut bo, mut cy] = p;
        let both = [(bo.id(), "Bo".to_owned()), (cy.id(), "Cy".to_owned())];
        let g = ana.core.create_group("Garden club", "Ana", &both).unwrap();
        bo.takes(&g, &ana.all_of(&g));
        cy.takes(&g, &ana.all_of(&g));
        let hello = cy.says(&g, "hello");
        ana.takes(&g, std::slice::from_ref(&hello));
        bo.takes(&g, std::slice::from_ref(&hello));

        let id = cy.id();
        let twice = cy.recovers_twice();
        for who in [&mut ana, &mut bo] {
            assert!(who.core.ingest_other(id, &twice).unwrap());
            assert!(who.core.others[&id].log.state().frozen);
        }
        // Nothing Cy wrote is undone, and what Cy's keys write is judged
        // like anyone's.
        assert_eq!(ana.said(&g), ["hello"]);
        let again = cy.says(&g, "still me");
        ana.takes(&g, std::slice::from_ref(&again));
        bo.takes(&g, std::slice::from_ref(&again));
        assert_eq!(ana.said(&g), ["hello", "still me"]);

        // Cy's device starts a new epoch, wrapped for everyone. The others
        // knew of the freeze before it reached them, so nothing has
        // changed since by their account. Even so nobody writes under an
        // epoch that someone frozen began: whoever writes next starts
        // another, and Cy is left out of it.
        let everyone = [cy.enc(), ana.enc(), bo.enc()];
        let begun = cy.begins_an_epoch(&g, &everyone);
        ana.takes(&g, std::slice::from_ref(&begun));
        bo.takes(&g, std::slice::from_ref(&begun));
        let theirs = ana.space(&g).current_epoch();
        assert_eq!(theirs, cy.space(&g).current_epoch());
        let after = ana.says(&g, "without cy");
        let entry = *ana.space(&g).heads().first().unwrap();
        assert!(ana.space(&g).entry(&entry).unwrap().starts_epoch());
        assert_ne!(ana.space(&g).current_epoch(), theirs);
        bo.takes(&g, std::slice::from_ref(&after));
        assert_eq!(bo.said(&g), ["hello", "still me", "without cy"]);
        cy.takes(&g, std::slice::from_ref(&after));
        assert!(!cy.space(&g).dag().contains(&entry), "Cy opened it");
        // and one new epoch is enough
        let more = bo.says(&g, "just us");
        let entry = *bo.space(&g).heads().first().unwrap();
        assert!(!bo.space(&g).entry(&entry).unwrap().starts_epoch());
        ana.takes(&g, std::slice::from_ref(&more));
        assert_eq!(ana.said(&g).len(), 4);
    }

    /// `spaces.md#when-to-rotate`: a writer starts a new epoch when it has
    /// learned that a member is frozen since the current one reached it.
    #[test]
    fn learning_that_someone_is_frozen_calls_for_a_new_epoch() {
        let mut p = [Person::new(), Person::new(), Person::new()];
        for i in 0..3 {
            for j in 0..3 {
                if i != j {
                    let (log, id) = (p[j].log(), p[j].id());
                    p[i].core.ingest_other(id, &log).unwrap();
                }
            }
        }
        let [mut ana, mut bo, mut cy] = p;
        let both = [(bo.id(), "Bo".to_owned()), (cy.id(), "Cy".to_owned())];
        let g = ana.core.create_group("Garden club", "Ana", &both).unwrap();
        bo.takes(&g, &ana.all_of(&g));
        cy.takes(&g, &ana.all_of(&g));
        let hello = cy.says(&g, "hello");
        ana.takes(&g, std::slice::from_ref(&hello));
        bo.takes(&g, std::slice::from_ref(&hello));

        // Ana learns that Cy is frozen, and Bo does not yet. Her next
        // entry starts an epoch that Cy is left out of.
        let twice = cy.recovers_twice();
        assert!(ana.core.ingest_other(cy.id(), &twice).unwrap());
        let known = ana.says(&g, "we know");
        assert!(ana.began_an_epoch(&g));
        let entry = *ana.space(&g).heads().first().unwrap();
        cy.takes(&g, std::slice::from_ref(&known));
        assert!(!cy.space(&g).dag().contains(&entry), "Cy opened it");
        ana.says(&g, "one is enough");
        assert!(!ana.began_an_epoch(&g));

        // It reaches Bo, who has heard nothing, and starts none. Then he
        // hears: by his device's account that is since the epoch reached
        // it, and nothing in the epoch says whom it was wrapped for, so
        // he starts another.
        bo.takes(&g, &ana.all_of(&g));
        bo.says(&g, "what of it");
        assert!(!bo.began_an_epoch(&g));
        assert!(bo.core.ingest_other(cy.id(), &twice).unwrap());
        let also = bo.says(&g, "so we do");
        assert!(bo.began_an_epoch(&g));
        let entry = *bo.space(&g).heads().first().unwrap();
        cy.takes(&g, std::slice::from_ref(&also));
        assert!(!cy.space(&g).dag().contains(&entry), "Cy opened it");
        // His reaches Ana with nothing new to her, and it ends there.
        ana.takes(&g, &bo.all_of(&g));
        ana.says(&g, "settled");
        assert!(!ana.began_an_epoch(&g));
    }

    impl Person {
        /// The device starts again, with what it kept on disk.
        fn restarts(&mut self) {
            let paths = Paths::at(self._dir.path());
            let keys = Arc::new(Keys::load_or_create(&paths.device_key()).unwrap());
            self.core = Core::load(&paths, keys).unwrap();
        }

        /// Whether the last thing this person wrote in a space began a new
        /// epoch.
        fn began_an_epoch(&self, space: &SpaceId) -> bool {
            let sp = self.space(space);
            let mine = sp.dag().log_order().iter().rev();
            let mut mine = mine.filter_map(|x| sp.entry(x));
            let last = mine.find(|e| e.author() == self.id()).unwrap();
            last.starts_epoch()
        }

        /// This person's identity moves to a new encryption key, as it
        /// does when one of their devices is removed. Returns the entry
        /// for the others' copies of their log.
        fn changes_key(&mut self) -> Vec<u8> {
            let ident = self.core.identity.as_ref().unwrap();
            let all = self.log();
            let genesis = IdentityEntry::decode(&all[0]).unwrap();
            let mut log = IdentityLog::from_genesis(genesis).unwrap();
            for e in &all[1..] {
                log.insert_bytes(e).unwrap();
            }
            let new = HybridKeyPair::generate();
            let signing = &self.core.keys.device.signing;
            let entry = log
                .set_encryption_key(signing, &new, ident.enc.first())
                .unwrap();
            entry.encode()
        }
    }

    /// The order things reach the devices of a group in, after one member's
    /// encryption key has changed.
    #[derive(Clone, Copy, Debug)]
    enum Order {
        /// Every device hears of the new key, then the member whose key it
        /// is writes, and that reaches everyone before anyone else writes.
        HeardFirst,
        /// The member whose key it is writes, and that reaches everyone
        /// before they hear of the new key. Then one device after another
        /// hears and writes, and what it writes reaches everyone before
        /// the next one hears.
        EpochFirst,
        /// Hearing, writing and delivering in an order drawn from a seed.
        Random(u64),
    }

    /// Ten members with one device each. One member's encryption key
    /// changes; every device hears of it and writes once after it has.
    /// Returns how many epochs were started after the change, and how many
    /// wraps they carried.
    fn epochs_after_a_key_change(order: Order) -> (usize, usize) {
        const N: usize = 10;
        let mut p: Vec<Person> = (0..N).map(|_| Person::new()).collect();
        for i in 0..N {
            for j in 0..N {
                if i != j {
                    let (log, id) = (p[j].log(), p[j].id());
                    p[i].core.ingest_other(id, &log).unwrap();
                }
            }
        }
        let others: Vec<([u8; 32], String)> =
            (1..N).map(|i| (p[i].id(), format!("member {i}"))).collect();
        let g = p[0].core.create_group("Ten", "member 0", &others).unwrap();
        let genesis = p[0].all_of(&g);
        for person in p.iter_mut().skip(1) {
            person.takes(&g, &genesis);
        }
        // The last member's key changes: their own device has it at once.
        let x = N - 1;
        let x_id = p[x].id();
        let moved = p[x].changes_key();
        assert!(
            p[x].core
                .ingest_identity(std::slice::from_ref(&moved), None)
                .unwrap()
                .changed
        );
        let mut heard = vec![false; N];
        heard[x] = true;
        let mut wrote = vec![false; N];
        let mut inbox: Vec<std::collections::VecDeque<Vec<u8>>> = vec![Default::default(); N];

        fn hear(p: &mut [Person], heard: &mut [bool], i: usize, x_id: [u8; 32], moved: &[u8]) {
            p[i].core.ingest_other(x_id, &[moved.to_vec()]).unwrap();
            heard[i] = true;
        }
        let write = |p: &mut Vec<Person>,
                     wrote: &mut Vec<bool>,
                     inbox: &mut Vec<std::collections::VecDeque<Vec<u8>>>,
                     i: usize| {
            let bytes = p[i].says(&g, "once");
            wrote[i] = true;
            for (j, to) in inbox.iter_mut().enumerate() {
                if j != i {
                    to.push_back(bytes.clone());
                }
            }
        };
        let deliver = |p: &mut Vec<Person>,
                       inbox: &mut Vec<std::collections::VecDeque<Vec<u8>>>,
                       j: usize| {
            if let Some(bytes) = inbox[j].pop_front() {
                p[j].takes(&g, &[bytes]);
            }
        };
        let deliver_all =
            |p: &mut Vec<Person>, inbox: &mut Vec<std::collections::VecDeque<Vec<u8>>>| {
                for j in 0..N {
                    while !inbox[j].is_empty() {
                        deliver(p, inbox, j);
                    }
                }
            };
        match order {
            Order::HeardFirst => {
                for i in 0..x {
                    hear(&mut p, &mut heard, i, x_id, &moved);
                }
                write(&mut p, &mut wrote, &mut inbox, x);
                deliver_all(&mut p, &mut inbox);
                for i in 0..x {
                    write(&mut p, &mut wrote, &mut inbox, i);
                    deliver_all(&mut p, &mut inbox);
                }
            }
            Order::EpochFirst => {
                write(&mut p, &mut wrote, &mut inbox, x);
                deliver_all(&mut p, &mut inbox);
                for i in 0..x {
                    hear(&mut p, &mut heard, i, x_id, &moved);
                    write(&mut p, &mut wrote, &mut inbox, i);
                    deliver_all(&mut p, &mut inbox);
                }
            }
            Order::Random(seed) => {
                let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
                let mut below = |n: usize| {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    (state % n as u64) as usize
                };
                loop {
                    // what can happen next: someone hears, someone who has
                    // heard writes, or something written reaches someone
                    let mut can: Vec<(u8, usize)> = Vec::new();
                    for i in 0..N {
                        if !heard[i] {
                            can.push((0, i));
                        } else if !wrote[i] {
                            can.push((1, i));
                        }
                        if !inbox[i].is_empty() {
                            can.push((2, i));
                        }
                    }
                    if can.is_empty() {
                        break;
                    }
                    match can[below(can.len())] {
                        (0, i) => hear(&mut p, &mut heard, i, x_id, &moved),
                        (1, i) => write(&mut p, &mut wrote, &mut inbox, i),
                        (_, j) => deliver(&mut p, &mut inbox, j),
                    }
                }
            }
        }
        deliver_all(&mut p, &mut inbox);
        assert!(heard.iter().all(|h| *h) && wrote.iter().all(|w| *w));
        // Everyone holds the same entries. Count what started an epoch
        // after the genesis, and the wraps those entries carry.
        let count = |person: &Person| -> (usize, usize) {
            let sp = person.space(&g);
            let starts = sp
                .dag()
                .iter()
                .filter(|(id, e)| **id != g && e.starts_epoch());
            let (mut epochs, mut wraps) = (0, 0);
            for (id, _) in starts {
                epochs += 1;
                wraps += sp.sealed(id).and_then(|s| s.wraps()).map_or(0, |w| w.len());
            }
            (epochs, wraps)
        };
        let counted = count(&p[0]);
        for person in &p {
            assert_eq!(person.space(&g).dag().len(), p[0].space(&g).dag().len());
            assert_eq!(count(person), counted);
            assert_eq!(person.said(&g).len(), N);
        }
        counted
    }

    /// What one changed key costs (`spaces.md#when-to-rotate`): each device
    /// goes by its own account of what it held when the current epoch
    /// reached it, so more than one device can start an epoch for the one
    /// change. A measurement, run with
    /// `cargo test -p cardinald --lib what_one_changed_key -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn what_one_changed_key_costs_in_epochs() {
        let (epochs, wraps) = epochs_after_a_key_change(Order::HeardFirst);
        eprintln!("MEASURE heard first: {epochs} epochs, {wraps} wraps");
        assert_eq!(epochs, 1);
        let (epochs, wraps) = epochs_after_a_key_change(Order::EpochFirst);
        eprintln!("MEASURE epoch first: {epochs} epochs, {wraps} wraps");
        assert_eq!(epochs, 10);
        let mut all = Vec::new();
        for seed in 1..=12 {
            let (epochs, wraps) = epochs_after_a_key_change(Order::Random(seed));
            eprintln!("MEASURE random order {seed}: {epochs} epochs, {wraps} wraps");
            assert!((1..=10).contains(&epochs));
            all.push(epochs);
        }
        all.sort();
        eprintln!(
            "MEASURE random orders: least {}, median {}, most {}",
            all[0],
            all[all.len() / 2],
            all[all.len() - 1]
        );
    }

    /// The two orders that bound it, as a test: one epoch where every
    /// device hears before the new epoch reaches it, and one from every
    /// device where each hears only after.
    #[test]
    fn one_changed_key_costs_between_one_epoch_and_one_from_every_device() {
        assert_eq!(epochs_after_a_key_change(Order::HeardFirst).0, 1);
        assert_eq!(epochs_after_a_key_change(Order::EpochFirst).0, 10);
    }

    /// `spaces.md#when-to-rotate`: since the epoch reached this device, by
    /// its own account, which it keeps as it keeps the space.
    #[test]
    fn a_new_epoch_is_due_when_a_members_key_has_changed_since_this_one_came() {
        let mut p = [Person::new(), Person::new(), Person::new()];
        for i in 0..3 {
            for j in 0..3 {
                if i != j {
                    let (log, id) = (p[j].log(), p[j].id());
                    p[i].core.ingest_other(id, &log).unwrap();
                }
            }
        }
        let [mut ana, mut bo, mut cy] = p;
        let both = [(bo.id(), "Bo".to_owned()), (cy.id(), "Cy".to_owned())];
        let g = ana.core.create_group("Garden club", "Ana", &both).unwrap();
        bo.takes(&g, &ana.all_of(&g));
        cy.takes(&g, &ana.all_of(&g));
        let hello = cy.says(&g, "hello");
        ana.takes(&g, std::slice::from_ref(&hello));
        bo.takes(&g, std::slice::from_ref(&hello));
        assert!(!cy.began_an_epoch(&g));

        // Bo's identity moves to a new key. Ana hears of it, and Cy does
        // not yet.
        let moved = bo.changes_key();
        assert!(ana
            .core
            .ingest_other(bo.id(), std::slice::from_ref(&moved))
            .unwrap());
        let first = ana.says(&g, "new keys");
        assert!(ana.began_an_epoch(&g));
        // one is enough
        let second = ana.says(&g, "same keys");
        assert!(!ana.began_an_epoch(&g));

        // Ana's epoch reaches Cy, whose device notes what it holds then:
        // Bo's old key. Nothing says with which of Bo's keys Ana wrapped
        // it. Cy's device starts again, and then hears of Bo's new key:
        // by its own account that is since the epoch reached it, so it
        // starts another. Two devices rotated for one change, which costs
        // wraps and nothing else.
        cy.takes(&g, &[first, second]);
        let quiet = cy.says(&g, "nothing new");
        assert!(!cy.began_an_epoch(&g));
        ana.takes(&g, std::slice::from_ref(&quiet));
        cy.restarts();
        assert!(cy
            .core
            .ingest_other(bo.id(), std::slice::from_ref(&moved))
            .unwrap());
        cy.restarts();
        let third = cy.says(&g, "new keys again");
        assert!(cy.began_an_epoch(&g));
        let fourth = cy.says(&g, "and no more");
        assert!(!cy.began_an_epoch(&g));

        // Cy's epoch reaches Ana with nothing changed since, so she starts
        // none: it ends there.
        ana.takes(&g, &[third, fourth]);
        ana.says(&g, "settled");
        assert!(!ana.began_an_epoch(&g));
        assert_eq!(ana.said(&g).len(), 7);
    }

    /// Someone added after an epoch reached this device is held to the key
    /// they had when the device first saw them in the space, and a new
    /// epoch that is due starts in the entry that adds someone.
    #[test]
    fn a_new_epoch_starts_with_an_addition_and_counts_who_came_since() {
        let mut p = [Person::new(), Person::new(), Person::new(), Person::new()];
        for i in 0..4 {
            for j in 0..4 {
                if i != j {
                    let (log, id) = (p[j].log(), p[j].id());
                    p[i].core.ingest_other(id, &log).unwrap();
                }
            }
        }
        let [mut ana, mut bo, mut cy, mut dee] = p;
        let bo_shown = [(bo.id(), "Bo".to_owned())];
        let g = ana
            .core
            .create_group("Garden club", "Ana", &bo_shown)
            .unwrap();
        let first = ana.space(&g).current_epoch();
        // Bo's key changes, and Ana adds Cy: the entry that adds Cy starts
        // the new epoch, wrapped for Cy as for the others.
        let moved = bo.changes_key();
        assert!(ana.core.ingest_other(bo.id(), &[moved]).unwrap());
        let cy_shown = [(cy.id(), "Cy".to_owned())];
        ana.core.add_to_group(&g, &cy_shown).unwrap();
        assert!(ana.began_an_epoch(&g));
        let second = ana.space(&g).current_epoch();
        assert_ne!(second, first);
        assert!(!ana.space(&g).added_beside_epoch());
        cy.takes(&g, &ana.all_of(&g));
        assert_eq!(cy.role(&g, &cy), Some(WRITER));
        let hello = cy.says(&g, "hello");
        ana.takes(&g, &[hello]);
        assert_eq!(ana.said(&g), ["hello"]);

        // With nothing due, an addition is written under the epoch there
        // is, with its key wrapped for whoever is added.
        let dee_shown = [(dee.id(), "Dee".to_owned())];
        ana.core.add_to_group(&g, &dee_shown).unwrap();
        assert!(!ana.began_an_epoch(&g));
        assert_eq!(ana.space(&g).current_epoch(), second);
        dee.takes(&g, &ana.all_of(&g));
        assert_eq!(dee.said(&g), ["hello"]);
        // Dee was added under this epoch and has its key: nothing is due.
        assert!(!ana.space(&g).added_beside_epoch());
        ana.says(&g, "welcome");
        assert!(!ana.began_an_epoch(&g));

        // Dee came after the epoch reached Ana's device, which has held
        // Dee to the key Dee had then. It changes, and that counts as any
        // member's does.
        let moved = dee.changes_key();
        assert!(ana.core.ingest_other(dee.id(), &[moved]).unwrap());
        ana.says(&g, "new keys");
        assert!(ana.began_an_epoch(&g));
        ana.says(&g, "and no more");
        assert!(!ana.began_an_epoch(&g));
    }

    /// P8 (`spaces.md#when-to-rotate`). A device starts an epoch wrapped
    /// for the members whose keys it holds. One whose identity log it did
    /// not hold yet was a member and was not wrapped for: the first key
    /// the device holds for them is a change, and its next write starts an
    /// epoch they can open. It used to take that first key for the key
    /// they had been given, and they were left out for good.
    #[test]
    fn a_member_whose_log_came_late_is_given_the_next_epoch() {
        let (mut ana, mut bo, mut cy) = (Person::new(), Person::new(), Person::new());
        for (a, b) in [(0, 1), (0, 2)] {
            let p = [&mut ana, &mut bo, &mut cy];
            let (log, id) = (p[b].log(), p[b].id());
            p[a].core.ingest_other(id, &log).unwrap();
            let (log, id) = (p[a].log(), p[a].id());
            p[b].core.ingest_other(id, &log).unwrap();
        }
        // Cy holds Bo's log, and Bo does not hold Cy's.
        cy.meets(&bo);
        let both = [(bo.id(), "Bo".to_owned()), (cy.id(), "Cy".to_owned())];
        let g = ana.core.create_group("Choir", "Ana", &both).unwrap();
        bo.takes(&g, &ana.all_of(&g));
        cy.takes(&g, &ana.all_of(&g));
        let joined = bo.says_reach(&g, false);
        cy.takes(&g, &[joined]);
        let first = bo.space(&g).current_epoch();
        assert_eq!(cy.space(&g).current_epoch(), first);
        // An epoch comes due on Bo's device, and it starts one: for Ana,
        // whose key it holds, and not for Cy.
        let moved = bo.changes_key();
        assert!(
            bo.core
                .ingest_identity(std::slice::from_ref(&moved), None)
                .unwrap()
                .changed
        );
        cy.core.ingest_other(bo.id(), &[moved]).unwrap();
        let second = bo.says_reach(&g, false);
        assert!(bo.began_an_epoch(&g));
        cy.takes(&g, &[second]);
        assert_eq!(cy.space(&g).current_epoch(), first, "Cy was wrapped for");
        // Cy's log reaches Bo's device. Nothing was written in the space
        // since, and no key of Cy's has changed.
        bo.meets(&cy);
        let third = bo.says_reach(&g, false);
        assert!(bo.began_an_epoch(&g), "Cy is left out for good");
        cy.takes(&g, &[third]);
        assert_eq!(cy.space(&g).current_epoch(), bo.space(&g).current_epoch());
        // Once is enough.
        bo.says_reach(&g, false);
        assert!(!bo.began_an_epoch(&g));
    }

    /// P9 (`spaces.md#when-to-rotate`). A member whose `leave` stops
    /// counting is a member the current epoch was started without: here a
    /// stolen device wrote the `leave`, an epoch was started without its
    /// person, and they then removed the device as lost. The first key a
    /// device holds for them, now that they are in the space again, is a
    /// change.
    #[test]
    fn a_member_whose_leave_stopped_counting_is_given_the_next_epoch() {
        use cardinal_identity::{EntryBuilder, IdentityOp};
        let [mut ana, mut bo, mut dee, _] = four();
        let both = [(bo.id(), "Bo".to_owned()), (dee.id(), "Dee".to_owned())];
        let g = ana.core.create_group("Choir", "Ana", &both).unwrap();
        bo.takes(&g, &ana.all_of(&g));
        dee.takes(&g, &ana.all_of(&g));
        let joined = dee.says_reach(&g, false);
        ana.takes(&g, &[joined]);
        // Dee's device, in someone else's hands, leaves the group.
        let (_, gone) = dee
            .core
            .write_entry(&g, relationship::leave_ops(&dee.id()))
            .unwrap();
        ana.takes(&g, &[gone]);
        assert!(ana.space(&g).has_left(&dee.id()));
        // Whoever writes next starts an epoch without Dee.
        ana.says(&g, "without Dee");
        assert!(ana.began_an_epoch(&g));
        ana.says(&g, "and once is enough");
        assert!(!ana.began_an_epoch(&g));
        // Dee removes the device as lost, with their recovery words: what
        // it wrote that nobody of theirs built on counts no longer.
        let head = {
            let ident = dee.core.identity.as_ref().unwrap();
            *ident.log.dag().log_order().last().unwrap()
        };
        let lost = dee.core.keys.device.signing.public_key();
        let removal = EntryBuilder::new(dee.id(), &[head])
            .op(IdentityOp::remove_key(lost))
            .sign(&dee.root)
            .unwrap()
            .encode();
        assert!(ana.core.ingest_other(dee.id(), &[removal]).unwrap());
        assert!(!ana.space(&g).has_left(&dee.id()), "the leave still counts");
        // Dee is in the space, and the epoch there is was not started for
        // them: the next write starts one that is.
        ana.says(&g, "with Dee again");
        assert!(ana.began_an_epoch(&g), "Dee is never given the key again");
        ana.says(&g, "and once is enough");
        assert!(!ana.began_an_epoch(&g));
    }

    /// D2. An entry is taken into the space in memory and then saved. If it
    /// cannot be saved it must not stay in memory: every later entry would
    /// name it as a parent, and after a restart they would wait for ever
    /// for an entry that is nowhere.
    #[test]
    fn an_entry_that_could_not_be_saved_is_not_kept_in_memory() {
        use cardinal_space::files;
        let mut ana = Person::new();
        let space = ana.core.files_id().unwrap();
        let a = files::create_folder(ROOT, "a");
        ana.core.write_entry(&space, vec![a]).unwrap();
        let held = |p: &Person| (p.space(&space).dag().len(), p.space(&space).heads());
        let before = held(&ana);
        ana.core
            .spaces
            .get_mut(&space)
            .unwrap()
            .file
            .break_for_test();
        let b = files::create_folder(ROOT, "b");
        assert!(ana.core.write_entry(&space, vec![b]).is_err());
        assert_eq!(held(&ana), before, "an entry that was not saved is held");
        // What is written next is whole, here and after a restart.
        let c = files::create_folder(ROOT, "c");
        let (c, _) = ana.core.write_entry(&space, vec![c]).unwrap();
        let after = held(&ana);
        assert_eq!(after.0, before.0 + 1);
        ana.restarts();
        assert_eq!(held(&ana), after);
        let sp = ana.space(&space);
        assert!(sp.validity().is_valid(&c) && sp.state().is_accepted(&c));
    }

    /// A file that someone moved into a place where a file means nothing is
    /// not shown, and is current state all the same: its content is never
    /// freed as an old version, so that moved back it is whole
    /// (`state.md#operations`, `cleanup.rs`).
    #[test]
    fn the_content_of_what_is_not_shown_is_still_current() {
        use cardinal_blob::BlobRef;
        use cardinal_encoding::Value;
        use cardinal_space::files::{self, Content};
        let mut ana = Person::new();
        let blob = |n: u8| BlobRef {
            id: [n; 32],
            key: [n + 100; 32],
            size: 5000,
            levels: 1,
        };
        let content = |n: u8| {
            let b = blob(n);
            Content::Blob(files::BlobRef {
                id: b.id,
                key: b.key,
                size: b.size,
                levels: b.levels,
            })
        };
        let space = ana.core.files_id().unwrap();
        let ops = vec![
            files::create_file(ROOT, "a.bin", &content(1), 0o644, None),
            files::create_file(ROOT, "b.bin", &content(2), 0o644, None),
        ];
        let (entry, _) = ana.core.write_entry(&space, ops).unwrap();
        let (a, b) = (
            files::created_node(&entry, 0),
            files::created_node(&entry, 1),
        );
        let shown = |p: &Person| -> Vec<u8> {
            let all = crate::fetch::current_blobs(p.space(&space));
            let mut ids: Vec<u8> = all.iter().map(|(_, b)| b.id[0]).collect();
            ids.sort();
            ids
        };
        // what is current, shown or not, less what is shown
        let unshown = |p: &Person| -> Vec<u8> {
            let listed = shown(p);
            let all = crate::fetch::current_refs(p.space(&space));
            let mut ids: Vec<u8> = all.iter().map(|b| b.id[0]).collect();
            assert!(listed.iter().all(|id| ids.contains(id)));
            ids.retain(|id| !listed.contains(id));
            ids.sort();
            ids
        };
        assert_eq!((shown(&ana), unshown(&ana)), (vec![1, 2], vec![]));
        // Moved into a file, and beside it a node of a kind nobody here
        // knows that names content of its own.
        let field = Record::new().with(9, Value::list([blob(3).to_record()]));
        let ops = vec![
            SpaceOp::mv(a, b, "a.bin"),
            SpaceOp::create(NodeKind::Uint(77), ROOT, "new", field),
        ];
        let (entry, _) = ana.core.write_entry(&space, ops).unwrap();
        assert!(ana.space(&space).state().is_accepted(&entry));
        assert_eq!((shown(&ana), unshown(&ana)), (vec![2], vec![1, 3]));
        // The cleaner knows every version there has been, and what is
        // current among them is what the folder shows and what it does not.
        let known = crate::cleanup::known_blobs(ana.space(&space));
        assert!(known.contains_key(&[1; 32]) && known.contains_key(&[2; 32]));
        // Moved back, it is shown again; deleted, the other is current no
        // longer.
        let odd = files::created_node(&entry, 1);
        let ops = vec![SpaceOp::mv(a, ROOT, "a.bin"), SpaceOp::delete(odd)];
        ana.core.write_entry(&space, ops).unwrap();
        assert_eq!((shown(&ana), unshown(&ana)), (vec![1, 2], vec![]));
    }

    /// `blobs.md#retention`: current state references every blob reference
    /// that a field of one of its nodes holds, whatever the node's kind,
    /// and a device that keeps a space in full fetches all of it, the
    /// content of a kind it does not know as much as a file's. One that
    /// keeps on demand fetches what is pinned; what nothing shows is never
    /// opened there.
    #[test]
    fn a_full_holder_fetches_the_content_of_kinds_it_does_not_know() {
        use cardinal_blob::BlobRef;
        use cardinal_encoding::Value;
        use cardinal_space::files::{self, Content};
        let [mut ana, mut bo, cy, _] = four();
        let blob = |n: u8| BlobRef {
            id: [n; 32],
            key: [n + 100; 32],
            size: 5000,
            levels: 1,
        };
        let held = |n: u8| Value::from(blob(n).to_record());
        let file = |n: u8| {
            let b = blob(n);
            Content::Blob(files::BlobRef {
                id: b.id,
                key: b.key,
                size: b.size,
                levels: b.levels,
            })
        };
        let odd = |name: &str, parent, value: Value| {
            let fields = Record::new().with(9, value);
            SpaceOp::create(NodeKind::Uint(77), parent, name, fields)
        };
        let space = ana.core.files_id().unwrap();
        // A file, and nodes of a kind nobody here knows: one holds a
        // reference in a list, one a record deep, one plainly, one the
        // file's own, and one is put in a folder made beside it.
        let deep = Record::new()
            .with(1, "caption")
            .with(2, Value::list([held(4)]));
        let beneath = Record::new().with(9, held(7));
        let ops = vec![
            files::create_file(ROOT, "a.bin", &file(1), 0o644, None),
            files::create_folder(ROOT, "gone"),
            odd("list", ROOT, Value::list([held(3)])),
            odd("deep", ROOT, deep.into()),
            odd("plain", ROOT, held(5)),
            odd("deleted", ROOT, held(6)),
            odd("same", ROOT, held(1)),
            SpaceOp::create_under(NodeKind::Uint(77), 1, "beneath", beneath),
        ];
        let (entry, _) = ana.core.write_entry(&space, ops).unwrap();
        assert!(ana.space(&space).state().is_accepted(&entry));
        let made = |k| files::created_node(&entry, k);
        let ids = |v: Vec<(String, BlobRef)>| {
            let mut ids: Vec<u8> = v.iter().map(|(_, b)| b.id[0]).collect();
            ids.sort();
            ids
        };
        let wanted = |p: &Person, on_demand, keep: &dyn Fn(&str, &BlobRef) -> bool| {
            let sp = p.space(&space);
            let shown = crate::fetch::current_blobs(sp);
            crate::fetch::wanted(sp, shown, on_demand, keep)
        };
        let nothing = |_: &str, _: &BlobRef| false;
        // In full: the file, and all that the other nodes hold, each once.
        let all = wanted(&ana, false, &nothing);
        let names: std::collections::HashSet<&str> = all.iter().map(|(p, _)| p.as_str()).collect();
        assert_eq!(names.len(), 6);
        assert_eq!(ids(all), [1, 3, 4, 5, 6, 7]);
        // What a field held before is not current, nor what a deleted
        // node holds, nor what is beneath one.
        let ops = vec![
            SpaceOp::set(made(4), 9, Some(held(8))),
            SpaceOp::delete(made(5)),
            SpaceOp::delete(made(1)),
        ];
        ana.core.write_entry(&space, ops).unwrap();
        assert_eq!(ids(wanted(&ana, false, &nothing)), [1, 3, 4, 8]);
        // On demand: what is pinned, and nothing that is not shown.
        assert_eq!(ids(wanted(&ana, true, &nothing)), [] as [u8; 0]);
        assert_eq!(ids(wanted(&ana, true, &|p, _| p == "a.bin")), [1]);

        // A group: what a kind nobody knows holds comes through a member
        // this person knows, who keeps it, and from their own devices if
        // they know nobody there.
        bo.knows(&ana, "Ana");
        let both = [(bo.id(), "Bo".to_owned()), (cy.id(), "Cy".to_owned())];
        let g = ana.core.create_group("Garden club", "Ana", &both).unwrap();
        let op = odd("plan", ROOT, held(9));
        let (entry, _) = ana.core.write_entry(&g, vec![op]).unwrap();
        bo.takes(&g, &ana.all_of(&g));
        assert!(bo.space(&g).state().is_accepted(&entry));
        let (a, me) = (ana.id(), Some(bo.id()));
        let of = |known: &dyn Fn(&[u8; 32]) -> bool, on_demand| {
            let sp = bo.space(&g);
            let all = crate::fetch::wanted_of_group(
                sp,
                "Groups/Garden club",
                me,
                known,
                on_demand,
                &|_| false,
            );
            let from = all.into_iter().map(|(from, (_, b))| (from, b.id[0]));
            from.collect::<Vec<_>>()
        };
        assert_eq!(of(&|w| *w == a, false), [(Some(a), 9)]);
        assert_eq!(of(&|_| false, false), [(None, 9)]);
        assert_eq!(of(&|w| *w == a, true), []);

        // Between two people each fetches all of it, in full, from the
        // other: what each wrote, and what the other did.
        ana.meets(&bo);
        bo.meets(&ana);
        let (rel, genesis) = ana.core.create_relationship(&bo.id()).unwrap();
        bo.core.accept_relationship(&genesis, &ana.id()).unwrap();
        let hers = odd("hers", ROOT, held(11));
        let (_, hers) = ana.core.write_entry(&rel, vec![hers]).unwrap();
        bo.core.ingest_space(rel, &[hers]).unwrap();
        let his = odd("his", ROOT, held(12));
        let (_, his) = bo.core.write_entry(&rel, vec![his]).unwrap();
        ana.core.ingest_space(rel, &[his]).unwrap();
        let sp = bo.space(&rel);
        let all = crate::fetch::wanted(sp, Vec::new(), false, &nothing);
        assert_eq!(ids(all), [11, 12]);
    }

    /// A store is made with its marker, and one with another, or with
    /// none, is never opened as far as it goes (`format.rs`).
    #[test]
    fn a_store_of_another_format_is_not_opened() {
        use crate::format::{self, Store};
        let ana = Person::new();
        let paths = Paths::at(ana._dir.path());
        assert_eq!(format::of(&paths), Store::Current);
        let keys = ana.core.keys.clone();
        assert!(Core::load(&paths, keys.clone()).is_ok());
        // what 0.1.13 left, and what a later version would
        for marker in [None, Some("1\n"), Some("3\n")] {
            match marker {
                None => std::fs::remove_file(format::marker(&paths)).unwrap(),
                Some(text) => std::fs::write(format::marker(&paths), text).unwrap(),
            }
            let refused = Core::load(&paths, keys.clone()).err().expect("opened");
            assert!(refused.to_string().contains("this version cannot read it"));
            let refused = setup::prepare(&paths).err().expect("set up over it");
            assert!(refused.to_string().contains("Nothing was changed"));
        }
        // An identity that arrives on a device with none, by pairing or by
        // restoring, makes a store as `init` does.
        let dir = tempfile::tempdir().unwrap();
        let fresh = Paths::at(dir.path());
        let keys = Arc::new(Keys::load_or_create(&fresh.device_key()).unwrap());
        let mut core = Core::load(&fresh, keys).unwrap();
        assert_eq!(format::of(&fresh), Store::Empty);
        core.install_identity(&ana.log()).unwrap();
        assert_eq!(format::of(&fresh), Store::Current);
    }

    /// What `cardinal free-space --unnamed` marks from: every blob
    /// reference in any entry this device holds of any space, wherever in
    /// an op it is, with the reasons that may not be all of them.
    #[test]
    fn every_blob_reference_in_what_is_held_is_named() {
        use cardinal_blob::BlobRef;
        use cardinal_encoding::Value;
        use cardinal_space::files::{self, Content};
        let (mut ana, mut bo) = (Person::new(), Person::new());
        ana.meets(&bo);
        bo.meets(&ana);
        let blob = |n: u8| BlobRef {
            id: [n; 32],
            key: [n + 100; 32],
            size: 5000,
            levels: 1,
        };
        let content = |n: u8| {
            let b = blob(n);
            Content::Blob(files::BlobRef {
                id: b.id,
                key: b.key,
                size: b.size,
                levels: b.levels,
            })
        };
        let named = |p: &Person| -> Vec<u8> {
            let (refs, unsure) = p.core.named_blobs();
            assert!(unsure.is_empty(), "{unsure:?}");
            let mut ids: Vec<u8> = refs.iter().map(|b| b.id[0]).collect();
            ids.sort();
            ids
        };
        assert!(named(&ana).is_empty());

        // A file, replaced: the old version is named as the current one is.
        let filespace = ana.core.files_id().unwrap();
        let made = files::create_file(ROOT, "a.bin", &content(1), 0o644, None);
        let (entry, _) = ana.core.write_entry(&filespace, vec![made]).unwrap();
        let node = files::created_node(&entry, 0);
        let replaced = files::set_content(node, &content(2));
        ana.core.write_entry(&filespace, vec![replaced]).unwrap();
        assert_eq!(named(&ana), [1, 2]);

        // An attachment in a conversation, deep in a list in a field, and
        // a reference somewhere no profile puts one.
        let (rel, genesis) = ana.core.create_relationship(&bo.id()).unwrap();
        bo.core.accept_relationship(&genesis, &ana.id()).unwrap();
        let c = relationship::conversation(ana.space(&rel)).unwrap();
        let attached = Value::list([Record::new()
            .with(1, "photo.jpg")
            .with(2, blob(3).to_record())
            .with(3, "image/jpeg")]);
        let fields = Record::new().with(1, "look").with(2, attached);
        let said = SpaceOp::create(NodeKind::Uint(2), c, "m", fields);
        let odd = SpaceOp::set(c, 99, Some(Value::list([blob(4).to_record()])));
        let (_, sent) = ana.core.write_entry(&rel, vec![said, odd]).unwrap();
        assert_eq!(named(&ana), [1, 2, 3, 4]);
        // Bo holds the conversation, and names what is in it.
        bo.takes(&rel, std::slice::from_ref(&sent));
        assert_eq!(named(&bo), [3, 4]);

        // An entry held for want of its parent is read all the same.
        let before = ana.says(&rel, "one");
        let more = SpaceOp::set(c, 98, Some(Value::Record(blob(5).to_record())));
        let (_, after) = ana.core.write_entry(&rel, vec![more]).unwrap();
        bo.takes(&rel, std::slice::from_ref(&after));
        assert!(bo.space(&rel).dag().held().next().is_some());
        assert_eq!(named(&bo), [3, 4, 5]);
        bo.takes(&rel, &[before]);
        assert_eq!(named(&bo), [3, 4, 5]);

        // An entry no key here opens says nothing of what it names, and
        // that is a reason to doubt: Ana starts an epoch that is not
        // wrapped for Bo.
        let alone = [ana.enc()];
        let begun = ana.begins_an_epoch(&rel, &alone);
        bo.takes(&rel, &[begun]);
        let (refs, unsure) = bo.core.named_blobs();
        assert_eq!(refs.len(), 3);
        assert_eq!(unsure.len(), 1, "{unsure:?}");
        assert!(unsure[0].contains("1 entries") && unsure[0].contains("cannot be opened"));
    }

    /// In a space that has ended a device writes only what witnesses or
    /// keeps its own person's work (`spaces.md#ending-a-space`), and that
    /// starts no epoch, whatever is due.
    #[test]
    fn nothing_but_a_witness_is_written_in_a_space_that_has_ended() {
        let (mut ana, mut bo) = (Person::new(), Person::new());
        ana.meets(&bo);
        bo.meets(&ana);
        let bo_shown = [(bo.id(), "Bo".to_owned())];
        let g = ana
            .core
            .create_group("Garden club", "Ana", &bo_shown)
            .unwrap();
        ana.says(&g, "hello");
        let end = vec![SpaceOp::succeed([7; 32])];
        ana.core.write_entry(&g, end).unwrap();
        assert!(ana.space(&g).ended());
        // Bo's key changes, which would call for a new epoch.
        let moved = bo.changes_key();
        assert!(ana.core.ingest_other(bo.id(), &[moved]).unwrap());
        let epoch = ana.space(&g).current_epoch();
        let heads = ana.space(&g).heads();
        let (id, _) = ana.core.write_entry(&g, Vec::new()).unwrap();
        let sp = ana.space(&g);
        assert!(!sp.entry(&id).unwrap().starts_epoch());
        assert_eq!(sp.current_epoch(), epoch);
        // it counts without being valid there, and nothing builds on it
        assert!(sp.validity().author_ok.contains(&id) && !sp.validity().is_valid(&id));
        assert_eq!(sp.heads(), heads);
        let c = relationship::conversation(sp).unwrap();
        let more = relationship::create_message(c, "anyone there?");
        assert!(ana.core.write_entry(&g, vec![more]).is_err());
    }

    /// `spaces.md#when-to-rotate`: someone added at the same time as a
    /// rotation was never given the key. Every device reads that from the
    /// entries, and whoever writes next starts a new epoch.
    #[test]
    fn someone_added_beside_a_rotation_is_given_the_next_key() {
        let mut p = [Person::new(), Person::new(), Person::new()];
        for i in 0..3 {
            for j in 0..3 {
                if i != j {
                    let (log, id) = (p[j].log(), p[j].id());
                    p[i].core.ingest_other(id, &log).unwrap();
                }
            }
        }
        let [mut ana, mut bo, mut cy] = p;
        let bo_shown = [(bo.id(), "Bo".to_owned())];
        let g = ana
            .core
            .create_group("Garden club", "Ana", &bo_shown)
            .unwrap();
        bo.takes(&g, &ana.all_of(&g));
        let hello = bo.says(&g, "hello");
        ana.takes(&g, std::slice::from_ref(&hello));

        // Ana adds Cy, under the first epoch, while Bo, who has not heard,
        // starts a second and writes under it.
        let cy_shown = [(cy.id(), "Cy".to_owned())];
        let added = ana.core.add_to_group(&g, &cy_shown).unwrap();
        let everyone = [bo.enc(), ana.enc()];
        let begun = bo.begins_an_epoch(&g, &everyone);
        assert!(!bo.space(&g).added_beside_epoch());
        let secret = bo.says(&g, "under the second");
        assert!(!bo.began_an_epoch(&g));
        ana.takes(&g, &[begun.clone(), secret.clone()]);
        bo.takes(&g, std::slice::from_ref(&added));
        cy.takes(&g, &ana.all_of(&g));
        // Cy is a member, with a key that opens nothing written now.
        for who in [&ana, &bo] {
            assert_eq!(who.role(&g, &cy), Some(WRITER));
            assert!(who.space(&g).added_beside_epoch());
        }
        assert_eq!(cy.said(&g), ["hello"]);

        // Whoever writes next starts a third, wrapped for Cy too, and it
        // carries the keys it supersedes: Cy reads what was written under
        // the second.
        let third = bo.says(&g, "welcome");
        assert!(bo.began_an_epoch(&g));
        assert!(!bo.space(&g).added_beside_epoch());
        ana.takes(&g, std::slice::from_ref(&third));
        cy.takes(&g, &[third]);
        assert_eq!(cy.said(&g), ["hello", "under the second", "welcome"]);
        // one is enough, for Ana as for Bo
        ana.says(&g, "hello Cy");
        assert!(!ana.began_an_epoch(&g));
        assert!(!ana.space(&g).added_beside_epoch());
    }

    // ---- succession (`spaces.md#succession`) ----

    impl Person {
        /// Everything in a space's set here, the trail included: what a
        /// reconciliation gives a member.
        fn set_of(&self, space: &SpaceId) -> Vec<Vec<u8>> {
            let Some(h) = self.core.spaces.get(space) else {
                return Vec::new();
            };
            let mut ids: Vec<&[u8; 32]> = h.locs.keys().collect();
            ids.sort();
            ids.into_iter().filter_map(|sid| h.get(sid)).collect()
        }

        /// Takes all of `from`'s set of `space`, and follows what stands.
        fn syncs(&mut self, from: &Person, space: &SpaceId, store: &cardinal_blob::MemStore) {
            let all = from.set_of(space);
            if !all.is_empty() {
                self.core.ingest_space(*space, &all).unwrap();
            }
            self.core.follow(store);
            // as reconciling with `from` does, which a device does with a
            // successor before it posts again there
            let held: Vec<SpaceId> = self.core.spaces.keys().copied().collect();
            self.core.synced.extend(held);
            self.core.follow(store);
        }

        fn holds(&self, space: &SpaceId) -> bool {
            self.core
                .spaces
                .get(space)
                .is_some_and(|h| h.space.is_some())
        }
    }

    /// Ana's group with Bo and Cy, which each has joined by saying hello.
    fn family() -> ([Person; 3], SpaceId) {
        let mut p = [Person::new(), Person::new(), Person::new()];
        for i in 0..3 {
            for j in 0..3 {
                if i != j {
                    let (log, id) = (p[j].log(), p[j].id());
                    p[i].core.ingest_other(id, &log).unwrap();
                }
            }
        }
        let [mut ana, mut bo, mut cy] = p;
        let both = [(bo.id(), "Bo".to_owned()), (cy.id(), "Cy".to_owned())];
        let g = ana.core.create_group("Family", "Ana", &both).unwrap();
        ana.says(&g, "hello from ana");
        for who in [&mut bo, &mut cy] {
            who.takes(&g, &ana.all_of(&g));
            let hi = who.says(&g, "hi");
            ana.takes(&g, &[hi]);
        }
        bo.takes(&g, &ana.all_of(&g));
        cy.takes(&g, &ana.all_of(&g));
        ([ana, bo, cy], g)
    }

    #[test]
    fn taking_someone_out_is_a_successor_the_others_follow() {
        let ([mut ana, mut bo, mut cy], g) = family();
        let stores = [(); 3].map(|_| cardinal_blob::MemStore::new());
        let done = ana
            .core
            .succeed(&stores[0], &g, &[(bo.id(), WRITER)])
            .unwrap();
        let s = done.new;
        assert_eq!(done.left_out, [cy.id()]);
        assert!(ana.space(&g).ended());
        assert_eq!(ana.core.current(&g), s);
        assert!(ana.core.is_superseded(&g) && !ana.core.is_superseded(&s));
        // The group goes on as it was, without Cy.
        let theirs = ana.space(&s);
        assert_eq!(group::name(theirs), "Family");
        assert_eq!(theirs.owner(), Some(ana.id()));
        assert_eq!(theirs.role_of(&cy.id()), None);
        assert_eq!(ana.said(&s), ["hello from ana", "hi", "hi"]);
        let names: Vec<Option<String>> =
            group::members(theirs).into_iter().map(|m| m.name).collect();
        assert!(names.contains(&Some("Bo".to_owned())));
        // The account says it took the old one's place.
        let acc = ana.core.account().unwrap().space.as_ref().unwrap();
        assert_eq!(account::followed_from(acc.state(), &g), [s]);

        // Bo's device follows on its own, and finds everything there.
        bo.syncs(&ana, &g, &stores[1]);
        assert!(bo.holds(&s));
        assert_eq!(bo.core.current(&g), s);
        assert_eq!(bo.said(&s), ["hello from ana", "hi", "hi"]);
        assert!(bo.core.is_joined(&s));
        let back = bo.says(&s, "just us now");
        ana.takes(&s, &[back]);
        assert!(ana.said(&s).contains(&"just us now".to_owned()));
        // Started again, his device holds it as it did: from the initial
        // state it checked, kept beside the space.
        let paths = Paths::at(bo._dir.path());
        let keys = Arc::new(Keys::load_or_create(&paths.device_key()).unwrap());
        let again = Core::load(&paths, keys).unwrap();
        let held = again.spaces[&s].space.as_ref().unwrap();
        let texts: Vec<String> = relationship::messages(held)
            .into_iter()
            .map(|m| m.text)
            .collect();
        assert_eq!(texts, bo.said(&s));
        assert_eq!(again.current(&g), s);

        // Cy's is told it was left out, keeps the old group as it was, and
        // can open nothing of the new one.
        cy.syncs(&ana, &g, &stores[2]);
        assert!(!cy.holds(&s));
        let (why, _) = cy.core.succession_news(&g);
        assert!(why.unwrap().contains("left out"));
        cy.takes(&s, &bo.set_of(&s));
        assert!(!cy.holds(&s));
        assert!(!cy.core.shares(&cy.id(), &s));
        assert!(!ana.core.shares(&cy.id(), &s) && !bo.core.shares(&cy.id(), &s));
        assert!(!cy.said(&g).contains(&"just us now".to_owned()));
        let c = relationship::conversation(cy.space(&g)).unwrap();
        let tried = cy
            .core
            .write_entry(&g, vec![relationship::create_message(c, "hello?")]);
        assert!(tried.is_err());
    }

    #[test]
    fn lowering_a_role_is_a_successor_naming_it() {
        let ([mut ana, mut bo, cy], g) = family();
        let store = cardinal_blob::MemStore::new();
        let (_, made) = ana
            .core
            .write_entry(&g, vec![SpaceOp::add_member(bo.id(), ADMIN)])
            .unwrap();
        bo.takes(&g, &[made]);
        assert_eq!(bo.role(&g, &bo), Some(ADMIN));
        let named = [(bo.id(), WRITER), (cy.id(), READER)];
        let s = ana.core.succeed(&store, &g, &named).unwrap().new;
        bo.syncs(&ana, &g, &store);
        assert_eq!(bo.role(&s, &bo), Some(WRITER));
        assert_eq!(bo.role(&s, &cy), Some(READER));
        assert_eq!(bo.role(&s, &ana), Some(OWNER));
        // An admin no more, Bo adds nobody there.
        let cy_shown = [(cy.id(), "Cy".to_owned())];
        let tried = bo.core.add_to_group(&s, &cy_shown).unwrap();
        ana.takes(&s, &[tried]);
        assert_eq!(ana.role(&s, &cy), Some(READER));
    }

    #[test]
    fn a_member_away_follows_later_and_sends_again_what_it_wrote() {
        let ([mut ana, mut bo, mut cy], g) = family();
        let stores = [(); 3].map(|_| cardinal_blob::MemStore::new());
        // A file in the group, before.
        let file = cardinal_space::files::Kinds::SHARED.create_file(
            ROOT,
            "plan.txt",
            &cardinal_space::files::Content::Inline(b"the plan".to_vec()),
            0o644,
            None,
        );
        let (_, f) = ana.core.write_entry(&g, vec![file]).unwrap();
        bo.takes(&g, &[f]);
        // Bo is away, and writes what nobody hears.
        let unheard = bo.says(&g, "written while away");
        let s = ana
            .core
            .succeed(&stores[0], &g, &[(bo.id(), WRITER)])
            .unwrap()
            .new;
        let (_, more) = ana
            .core
            .write_entry(
                &s,
                vec![relationship::create_message(
                    relationship::conversation(ana.space(&s)).unwrap(),
                    "while bo was away",
                )],
            )
            .unwrap();
        let _ = (more, unheard);
        // The file came across, under the same node.
        let files = |p: &Person, sp: &SpaceId| -> Vec<String> {
            let st = p.space(sp).state();
            let mut v: Vec<String> = st
                .children(&ROOT)
                .into_iter()
                .filter(|n| n.name == "plan.txt")
                .map(|n| hex::encode(n.id))
                .collect();
            v.sort();
            v
        };
        assert_eq!(files(&ana, &s), files(&ana, &g));
        assert_eq!(files(&ana, &s).len(), 1);
        // Bo comes back: he takes the old space, its trail, and follows.
        bo.syncs(&ana, &g, &stores[1]);
        assert!(bo.holds(&s));
        bo.takes(&s, &ana.set_of(&s));
        bo.core.follow(&stores[1]);
        assert!(bo.said(&s).contains(&"while bo was away".to_owned()));
        // What he wrote that the cut did not carry is not posted again on
        // its own (D106): he is told, and sends it again, once, and it
        // reaches Ana.
        assert!(!bo.said(&s).contains(&"written while away".to_owned()));
        assert_eq!(bo.core.held_back(&s), 1);
        bo.core.send_again(&s).unwrap();
        assert!(bo.said(&s).contains(&"written while away".to_owned()));
        bo.core.follow(&stores[1]);
        assert!(bo.core.send_again(&s).unwrap().is_empty());
        let n = bo
            .said(&s)
            .iter()
            .filter(|m| *m == "written while away")
            .count();
        assert_eq!(n, 1);
        ana.syncs(&bo, &s, &stores[0]);
        assert!(ana.said(&s).contains(&"written while away".to_owned()));
        // and was sent by Bo's own device, which wrote it
        let again = relationship::messages(ana.space(&s));
        let m = again
            .iter()
            .find(|m| m.text == "written while away")
            .unwrap();
        assert_eq!(m.author, bo.id());
        let _ = cy;
        let _ = &mut cy;
    }

    #[test]
    fn of_two_successions_one_stands_and_everyone_moves_to_it() {
        let ([mut ana, mut bo, mut cy], g) = family();
        let stores = [(); 4].map(|_| cardinal_blob::MemStore::new());
        // Another device of Ana's holds what hers does, and has not heard
        // of what hers does next.
        let other_dir = tempfile::tempdir().unwrap();
        let copy = std::process::Command::new("cp")
            .arg("-a")
            .arg(format!("{}/.", ana._dir.path().display()))
            .arg(other_dir.path())
            .status()
            .unwrap();
        assert!(copy.success());
        let paths = Paths::at(other_dir.path());
        let keys = Arc::new(Keys::load_or_create(&paths.device_key()).unwrap());
        let mut ana2 = Person {
            _dir: other_dir,
            core: Core::load(&paths, keys).unwrap(),
            // the words are no part of this
            root: cardinal_crypto::SigningKey::generate(),
        };
        // One takes Cy out, the other Bo.
        let s1 = ana
            .core
            .succeed(&stores[0], &g, &[(bo.id(), WRITER)])
            .unwrap()
            .new;
        let s2 = ana2
            .core
            .succeed(&stores[3], &g, &[(cy.id(), WRITER)])
            .unwrap()
            .new;
        // Each follows the one it hears of, and writes there.
        bo.syncs(&ana, &g, &stores[1]);
        cy.syncs(&ana2, &g, &stores[2]);
        assert!(bo.holds(&s1) && cy.holds(&s2));
        let in_s1 = ana.says(&s1, "ana in the first");
        bo.takes(&s1, &[in_s1]);
        let in_s2 = ana2.says(&s2, "ana in the second");
        cy.takes(&s2, &[in_s2]);
        // Then everyone hears of both. The smallest stands.
        let (win, lose) = if s1 < s2 { (s1, s2) } else { (s2, s1) };
        ana2.syncs(&ana, &g, &stores[3]);
        for p in [&mut ana, &mut bo, &mut cy] {
            p.syncs(&ana2, &g, &stores[1]);
        }
        for p in [&ana, &ana2] {
            assert_eq!(p.space(&g).successor(), Some(win));
            assert_eq!(p.core.current(&g), win);
            if p.holds(&lose) {
                assert_eq!(p.core.current(&lose), win);
            }
            // The owner is shown the one that did not stand.
            let (_, lost) = p.core.succession_news(&g);
            assert!(
                lost.contains(&lose) || !p.core.spaces.contains_key(&lose),
                "{lost:?}"
            );
        }
        // Whoever only the winner names is in it, and whoever only the
        // other named is out of both.
        let (stays, goes) = if win == s1 { (&bo, &cy) } else { (&cy, &bo) };
        assert_eq!(stays.core.current(&g), win);
        assert!(stays.holds(&win));
        assert_ne!(goes.core.current(&g), win);
        let (why, _) = goes.core.succession_news(&g);
        assert!(why.unwrap().contains("left out"));
        // What Ana wrote in the one that did not stand is not posted again
        // on its own (D106): it is counted for her, who may send it again.
        let (writer, lost_text) = if win == s1 {
            (&mut ana2, "ana in the second")
        } else {
            (&mut ana, "ana in the first")
        };
        assert!(!writer.said(&win).contains(&lost_text.to_owned()));
        assert_eq!(writer.core.held_back(&win), 1);
        // and the owner is told what the one that did not stand changed
        let listed = crate::groups::list_of_by_name(&writer.core);
        let lost = listed["groups"][0]["did_not_stand_changes"].clone();
        assert_eq!(
            lost[0]["taken_out"].as_array().unwrap().len(),
            1,
            "{listed}"
        );
        let posted = writer.core.send_again(&win).unwrap();
        assert_eq!(posted.len(), 1);
        assert!(writer.said(&win).contains(&lost_text.to_owned()));
        assert_eq!(writer.core.held_back(&win), 0);
    }

    #[test]
    fn the_old_spaces_tokens_serve_the_successor() {
        let ([mut ana, mut bo, _cy], g) = family();
        let store = cardinal_blob::MemStore::new();
        let own = *bo.core.keys.link.public_key().x25519();
        let me = bo.id();
        let reach = relationship::Reach {
            endpoints: Vec::new(),
            host: own,
            token: [4; 16],
            extra: Default::default(),
        };
        let (_, set) = bo
            .core
            .write_entry(&g, vec![relationship::set_reach(&me, &[reach])])
            .unwrap();
        ana.takes(&g, &[set]);
        let s = ana
            .core
            .succeed(&store, &g, &[(bo.id(), WRITER)])
            .unwrap()
            .new;
        // carried: the others reach Bo there with the token he gave
        assert_eq!(ana.core.reach_of(&s, &me).len(), 1);
        bo.syncs(&ana, &g, &store);
        assert_eq!(bo.core.space_of_token(&[4; 16]), Some(s));
        assert!(bo.core.tokens_given(&s, &own).contains(&[4; 16]));
        // and an envelope sealed under the successor's first epoch opens
        let epoch = bo.space(&s).current_epoch().unwrap();
        let (found, key) = bo.core.envelope_space(&[4; 16], &epoch).unwrap();
        assert_eq!(found, s);
        assert!(key.is_some());
        // Cy, left out, knew it: Bo's device, his host, gives the successor
        // one of its own, and the old one still serves.
        let due = bo.core.own_entry_due(&s, true, None, |_| true, || [5; 16]);
        let due = due.expect("a new token is due");
        assert_eq!(due.iter().map(|r| r.token).collect::<Vec<_>>(), [[5; 16]]);
        assert!(bo.core.tokens_given(&s, &own).contains(&[4; 16]));
    }

    #[test]
    fn work_the_standing_cut_carried_is_not_counted_again_from_a_rival() {
        // Two of Ana's devices each take Cy out; one held Bo's message,
        // the other did not. Bo follows the one without it, where his
        // message is counted as not carried, and sends it again; when the
        // one with it stands, it is not counted again, and what he wrote
        // in the first is.
        for _ in 0..40 {
            let ([mut ana, mut bo, _cy], g) = family();
            let stores = [(); 3].map(|_| cardinal_blob::MemStore::new());
            let other_dir = tempfile::tempdir().unwrap();
            let copy = std::process::Command::new("cp")
                .arg("-a")
                .arg(format!("{}/.", ana._dir.path().display()))
                .arg(other_dir.path())
                .status()
                .unwrap();
            assert!(copy.success());
            let paths = Paths::at(other_dir.path());
            let keys = Arc::new(Keys::load_or_create(&paths.device_key()).unwrap());
            let mut ana2 = Person {
                _dir: other_dir,
                core: Core::load(&paths, keys).unwrap(),
                root: cardinal_crypto::SigningKey::generate(),
            };
            let said = bo.says(&g, "bo's before");
            ana2.takes(&g, &[said]);
            let s1 = ana
                .core
                .succeed(&stores[0], &g, &[(bo.id(), WRITER)])
                .unwrap()
                .new;
            let s2 = ana2
                .core
                .succeed(&stores[2], &g, &[(bo.id(), WRITER)])
                .unwrap()
                .new;
            if s2 > s1 {
                continue;
            }
            bo.syncs(&ana, &g, &stores[1]);
            assert!(bo.holds(&s1));
            let n = |p: &Person, sp: &SpaceId| {
                p.said(sp).iter().filter(|m| *m == "bo's before").count()
            };
            assert_eq!(n(&bo, &s1), 0, "nothing is posted again on its own");
            assert_eq!(bo.core.held_back(&s1), 1);
            assert_eq!(bo.core.send_again(&s1).unwrap().len(), 1);
            assert_eq!(n(&bo, &s1), 1);
            assert_eq!(bo.core.held_back(&s1), 0);
            bo.says(&s1, "bo's in the first");
            bo.syncs(&ana2, &g, &stores[1]);
            assert_eq!(bo.core.current(&g), s2);
            assert!(bo.holds(&s2));
            bo.core.follow(&stores[1]);
            // carried there, and not counted again; what he wrote in the
            // first is
            assert_eq!(n(&bo, &s2), 1, "{:?}", bo.said(&s2));
            assert_eq!(bo.core.held_back(&s2), 1);
            bo.core.send_again(&s2).unwrap();
            assert_eq!(n(&bo, &s2), 1, "{:?}", bo.said(&s2));
            assert!(bo.said(&s2).contains(&"bo's in the first".to_owned()));
            return;
        }
        panic!("the second succession never had the smaller id");
    }

    #[test]
    fn work_sent_again_before_a_crash_is_not_written_twice() {
        let ([mut ana, mut bo, _cy], g) = family();
        let store = cardinal_blob::MemStore::new();
        bo.says(&g, "unheard");
        let s = ana
            .core
            .succeed(&store, &g, &[(bo.id(), WRITER)])
            .unwrap()
            .new;
        bo.syncs(&ana, &g, &store);
        let n = |p: &Person| p.said(&s).iter().filter(|m| *m == "unheard").count();
        assert_eq!(n(&bo), 0);
        bo.core.send_again(&s).unwrap();
        assert_eq!(n(&bo), 1);
        // As if it stopped after writing and before noting it.
        let h = bo.core.spaces.get_mut(&s).unwrap();
        let (new, origin) = h.notes.posted.pop_first().unwrap();
        let written = hex::decode(&new).unwrap();
        let written: EntryId = written.try_into().unwrap();
        let ops = h
            .space
            .as_ref()
            .unwrap()
            .entry(&written)
            .unwrap()
            .ops()
            .to_vec();
        h.notes.pending.insert(origin, ops_hash(&ops));
        bo.core.follow(&store);
        assert_eq!(n(&bo), 1, "nothing is posted again on its own");
        bo.core.send_again(&s).unwrap();
        assert_eq!(n(&bo), 1);
        let h = &bo.core.spaces[&s];
        assert!(h.notes.pending.is_empty());
        assert_eq!(h.notes.posted.len(), 1);
        assert_eq!(bo.core.held_back(&s), 0);
    }

    #[test]
    fn a_device_that_stopped_while_following_writes_the_account_after() {
        let ([mut ana, mut bo, _cy], g) = family();
        let store = cardinal_blob::MemStore::new();
        let s = ana
            .core
            .succeed(&store, &g, &[(bo.id(), WRITER)])
            .unwrap()
            .new;
        bo.syncs(&ana, &g, &store);
        assert!(bo.core.is_joined(&s));
        // its node for the successor never written
        let acc = bo.core.account_id().unwrap();
        let st = bo.space(&acc).state();
        let gone: Vec<SpaceOp> = account::spaces(st)
            .into_iter()
            .filter(|r| r.space == s)
            .map(|r| SpaceOp::delete(r.node))
            .collect();
        bo.core.write_entry(&acc, gone).unwrap();
        bo.core.follow(&store);
        assert!(bo.core.is_joined(&s));
    }

    /// D112 (`spaces.md#following`): a successor whose genesis names a
    /// base this software does not know is not followed. The member keeps
    /// the old group, and is told to update, by its name.
    #[test]
    fn a_successor_of_a_base_this_software_does_not_know_is_not_followed() {
        use cardinal_space::{EpochKey, SealedEntry, SpaceEntryBuilder};
        let ([ana, mut bo, _cy], g) = family();
        let store = cardinal_blob::MemStore::new();
        let ident = ana.core.identity.as_ref().unwrap();
        let signing = &ana.core.keys.device.signing;
        let start = Record::new()
            .with(0, 1u32)
            .with(1, 4u32)
            .with(3, g)
            .with(5, Record::new().with(1, [9u8; 32]));
        let epoch = EpochKey::generate();
        let wraps = vec![epoch.wrap(&ana.enc()), epoch.wrap(&bo.enc())];
        let head = cardinal_space::space::author_head(&ident.log, &signing.public_key());
        let genesis = SpaceEntryBuilder::genesis(ana.id(), head, epoch.id())
            .op(SpaceOp::from_record(start))
            .op(SpaceOp::add_member(ana.id(), OWNER))
            .op(SpaceOp::add_member(bo.id(), WRITER))
            .wraps(&wraps)
            .sign(signing)
            .unwrap();
        let s = genesis.id();
        let sealed = SealedEntry::seal(&genesis, &epoch, Some(wraps)).unwrap();
        let mut ana = ana;
        let (_, end) = ana.core.write_entry(&g, vec![SpaceOp::succeed(s)]).unwrap();
        let mut all = ana.all_of(&g);
        all.push(end);
        all.push(sealed.encode());
        bo.takes(&g, &all);
        bo.core.follow(&store);
        assert!(!bo.holds(&s));
        assert!(bo.holds(&g));
        let (ended, _) = bo.core.succession_news(&g);
        assert_eq!(ended.as_deref(), Some("Update to follow Family"));
    }

    #[test]
    fn a_successor_opened_unchecked_is_left_when_it_does_not_match() {
        let ([mut ana, _bo, _cy], g) = family();
        let mut dan = Person::new();
        dan.meets(&ana);
        ana.meets(&dan);
        let dan_shown = [(dan.id(), "Dan".to_owned())];
        let added = ana.core.add_to_group(&g, &dan_shown).unwrap();
        let _ = added;
        // Ana's device writes a successor whose initial state is not the
        // state at its cut: it pins no log, so nothing counts there, and
        // it claims the whole group.
        let store = cardinal_blob::MemStore::new();
        let ident = ana.core.identity.as_ref().unwrap();
        let sp = ana.space(&g);
        let epoch = cardinal_space::EpochKey::generate();
        let claimed = sp.state().canonical();
        let empty = cardinal_space::State::from_canonical(group::GROUP, &claimed).unwrap();
        let (initial, canonical) = super::succession::initial_ref_for_test(&store, &epoch, &empty);
        let from = cardinal_space::entry::Succession {
            succeeds: Some(g),
            initial_state: Some(initial),
            cut: sp.heads(),
            ..Default::default()
        };
        let (forged, genesis) = Space::create_successor(
            group::GROUP,
            &from,
            epoch,
            empty,
            &ident.log,
            &ana.core.keys.device.signing,
            &[&ana.enc(), &dan.enc()],
            vec![
                SpaceOp::add_member(ana.id(), OWNER),
                SpaceOp::add_member(dan.id(), WRITER),
            ],
            Some(now_ms()),
        )
        .unwrap();
        let s = forged.id();
        let (_, end) = ana.core.write_entry(&g, vec![SpaceOp::succeed(s)]).unwrap();
        // Dan has the successor alone, and opens it on what he is given.
        dan.takes(&s, &[genesis.encode()]);
        assert!(!dan.holds(&s));
        assert_eq!(dan.core.initial_wanted().len(), 1);
        dan.core.take_initial(&s, &canonical).unwrap();
        assert!(dan.holds(&s));
        // Then the group comes, with its end: checked now, it fails, and
        // he leaves the successor.
        let mut all = ana.all_of(&g);
        all.push(end);
        all.push(genesis.encode());
        dan.takes(&g, &all);
        dan.core.follow(&store);
        assert!(!dan.holds(&s));
        let (why, _) = dan.core.succession_news(&g);
        assert!(why.unwrap().contains("does not match"));
        // and it is not taken on anyone's word again
        assert!(dan.core.take_initial(&s, &canonical).is_err());
    }

    #[test]
    fn work_not_carried_is_counted_and_never_posted_on_its_own() {
        let ([mut ana, bo, mut cy], g) = family();
        let stores = [(); 3].map(|_| cardinal_blob::MemStore::new());
        let mut dee = Person::new();
        dee.meets(&ana);
        ana.meets(&dee);
        // Cy writes while everyone is away.
        cy.says(&g, "cy, unheard");
        // Ana takes Bo out, and adds Dee to what is in its place.
        let s = ana
            .core
            .succeed(&stores[0], &g, &[(cy.id(), WRITER)])
            .unwrap()
            .new;
        let _ = bo;
        let dee_shown = [(dee.id(), "Dee".to_owned())];
        ana.core.add_to_group(&s, &dee_shown).unwrap();
        // Cy hears of the end and follows: his work stays where he wrote
        // it, and is counted for him (D106).
        cy.core.ingest_space(g, &ana.set_of(&g)).unwrap();
        cy.core.follow(&stores[2]);
        assert!(cy.holds(&s));
        assert!(!cy.said(&s).contains(&"cy, unheard".to_owned()));
        assert_eq!(cy.core.held_back(&s), 1);
        cy.takes(&s, &ana.set_of(&s));
        cy.core.mark_synced(&s);
        cy.core.follow(&stores[2]);
        assert!(!cy.said(&s).contains(&"cy, unheard".to_owned()));
        assert_eq!(cy.core.held_back(&s), 1);
        // The owner has nothing of hers counted: her `succeed` is no work
        // of anyone's.
        ana.core.mark_synced(&s);
        ana.core.follow(&stores[0]);
        assert_eq!(ana.core.held_back(&s), 0);
    }

    #[test]
    fn how_a_group_moved_is_told_for_a_week_from_when_it_came() {
        let ([mut ana, mut bo, _cy], g) = family();
        let store = cardinal_blob::MemStore::new();
        let s = ana
            .core
            .succeed(&store, &g, &[(bo.id(), WRITER)])
            .unwrap()
            .new;
        bo.syncs(&ana, &g, &store);
        let moved =
            |p: &Person| crate::groups::list_of_by_name(&p.core)["groups"][0]["moved"].clone();
        let now = moved(&bo);
        assert_eq!(now["taken_out"].as_array().unwrap().len(), 1, "{now}");
        assert!(now["seen"].as_u64().is_some());
        // Whatever the mover's clock said, it ages from when this device
        // first held it.
        let h = bo.core.spaces.get_mut(&s).unwrap();
        h.notes.first_seen_ms = Some(now_ms() - 8 * 24 * 3600 * 1000);
        assert!(moved(&bo).is_null());
    }

    /// D75 under a succession (`profiles.md#account`, "A successor takes
    /// its place"). Bo says no to naming his host in the group on a device
    /// that has not followed yet, after the cut: the successor carried his
    /// list as it was, and no `set` of a reach node is posted again. His
    /// device says the no again there when it follows, and the record for
    /// the old space holds for the successor until a yes clears it.
    #[test]
    fn a_no_said_after_the_cut_is_said_again_in_the_successor() {
        let ([mut ana, mut bo, _cy], g) = family();
        let store = cardinal_blob::MemStore::new();
        bo.hosts_at("127.0.0.1:7171");
        let named = bo.says_reach(&g, true);
        ana.takes(&g, &[named]);
        let s = ana
            .core
            .succeed(&store, &g, &[(bo.id(), WRITER)])
            .unwrap()
            .new;
        // after the cut, before the `succeed` reached him
        bo.says_reach(&g, false);
        assert!(bo.core.hosts_no(&g).no_hosts);
        bo.syncs(&ana, &g, &store);
        assert!(bo.holds(&s));
        let me = bo.id();
        assert!(bo.core.reach_is_set(&s, &me));
        assert!(bo.core.reach_of(&s, &me).is_empty(), "the no stands");
        let no = bo.core.hosts_no(&s);
        assert!(no.no_hosts);
        // said once
        let n = bo.space(&s).dag().len();
        bo.core.follow(&store);
        assert_eq!(bo.space(&s).dag().len(), n);
        // A yes in the successor clears the record, there and before it.
        let acc = bo.core.account_id().unwrap();
        let chain = bo.core.chain(&s);
        assert_eq!(chain, [s, g]);
        let host = *bo.core.mailboxes()[0].0.link_key.x25519();
        let yes = account::yes_ops(bo.space(&acc).state(), &chain, &[host]);
        bo.core.write_entry(&acc, yes).unwrap();
        assert!(!bo.core.hosts_no(&s).no_hosts);
        assert!(!bo.core.hosts_no(&g).no_hosts);
    }

    /// The same for one host taken out by hand ("not this host here").
    #[test]
    fn a_host_taken_out_after_the_cut_is_taken_out_of_the_successor() {
        let ([mut ana, mut bo, _cy], g) = family();
        let store = cardinal_blob::MemStore::new();
        bo.hosts_at("127.0.0.1:7171");
        let named = bo.says_reach(&g, true);
        ana.takes(&g, &[named]);
        let s = ana
            .core
            .succeed(&store, &g, &[(bo.id(), WRITER)])
            .unwrap()
            .new;
        let me = bo.id();
        let host = *bo.core.mailboxes()[0].0.link_key.x25519();
        let acc = bo.core.account_id().unwrap();
        let ops = account::not_this_host_ops(bo.space(&acc).state(), &[g], "Family", &host);
        let (made, _) = bo.core.write_entry(&acc, ops).unwrap();
        let ops = vec![
            relationship::set_reach(&me, &[]),
            relationship::set_rests_on(&me, &made),
        ];
        bo.core.write_entry(&g, ops).unwrap();
        bo.syncs(&ana, &g, &store);
        assert!(bo.holds(&s));
        assert!(bo.core.reach_of(&s, &me).is_empty());
        assert!(bo.core.hosts_no(&s).not_this(&host));
        assert!(!bo.core.hosts_no(&s).no_hosts);
        assert_eq!(
            relationship::rests_on(bo.space(&s).state(), &me),
            [made],
            "the list rests on the record"
        );
    }

    /// An offer the person said no to is not followed, and is not offered
    /// again by its successor; a successor the account knows of by field
    /// 4 alone is declined with it.
    #[test]
    fn a_declined_group_is_not_offered_again_by_its_successor() {
        let [mut ana, mut bo, _, _] = four();
        bo.knows(&ana, "Ana");
        let bo_shown = [(bo.id(), "Bo".to_owned())];
        let g = ana.core.create_group("Club", "Ana", &bo_shown).unwrap();
        bo.takes(&g, &ana.all_of(&g));
        let acc = bo.core.account_id().unwrap();
        let no = account::create_declined(&g, "Club");
        bo.core.write_entry(&acc, vec![no]).unwrap();
        let store = cardinal_blob::MemStore::new();
        let s = ana
            .core
            .succeed(&store, &g, &[(bo.id(), WRITER)])
            .unwrap()
            .new;
        bo.syncs(&ana, &g, &store);
        assert!(!bo.holds(&s), "a declined offer is not followed");
        let listed = crate::groups::list_of_by_name(&bo.core);
        assert_eq!(listed["offers"].as_array().unwrap().len(), 0, "{listed}");
        assert!(bo.core.is_declined(&g));
        // known by the account alone, as another device's node says
        let rec = Record::new().with(1, s).with(2, "Club").with(4, g);
        let op = SpaceOp::create(NodeKind::Uint(account::SPACE), ROOT, "Club", rec);
        bo.core.write_entry(&acc, vec![op]).unwrap();
        assert_eq!(bo.core.chain(&s), [s, g]);
        assert!(bo.core.is_declined(&s));
    }

    /// Two contact nodes for one identity, made at once on two devices,
    /// are one contact: a guardian is given the account only where every
    /// node says so and none refuses them (`presence.rs`).
    #[test]
    fn a_guardian_refused_on_one_of_two_nodes_is_given_nothing() {
        let [ana, mut bo, _, _] = four();
        bo.knows(&ana, "Ana");
        bo.knows(&ana, "Ana");
        let acc = bo.core.account_id().unwrap();
        let nodes: Vec<_> = bo.core.contacts().into_iter().map(|c| c.node).collect();
        assert_eq!(nodes.len(), 2);
        let marks: Vec<_> = nodes
            .iter()
            .map(|n| account::set_field(*n, account::GUARDIAN, true))
            .collect();
        bo.core.write_entry(&acc, marks).unwrap();
        let all = account::contacts(bo.space(&acc).state());
        assert!(account::connects(&all, &ana.id()));
        assert!(holds_for(&all, &ana.id()));
        // the other node says nothing of guarding: not given
        let unmark = account::set_field(nodes[1], account::GUARDIAN, false);
        bo.core.write_entry(&acc, vec![unmark]).unwrap();
        let all = account::contacts(bo.space(&acc).state());
        assert!(!holds_for(&all, &ana.id()));
        let mark = account::set_field(nodes[1], account::GUARDIAN, true);
        bo.core.write_entry(&acc, vec![mark]).unwrap();
        // refused on one node of the two: refused
        let refuse = account::set_field(nodes[1], account::REFUSED, true);
        bo.core.write_entry(&acc, vec![refuse]).unwrap();
        let all = account::contacts(bo.space(&acc).state());
        assert!(!account::connects(&all, &ana.id()));
        assert!(account::refused(&all, &ana.id()));
        assert!(!holds_for(&all, &ana.id()));
    }

    /// A copy of a log, to write entries for it as a device of its person
    /// would: its entries, the genesis first.
    fn standalone(entries: &[Vec<u8>]) -> IdentityLog {
        let genesis = IdentityEntry::decode(&entries[0]).unwrap();
        let mut log = IdentityLog::from_genesis(genesis).unwrap();
        for e in &entries[1..] {
            log.insert_bytes(e).unwrap();
        }
        log
    }

    /// Ana's group, which Dee joined and then left from another device of
    /// theirs, which they removed afterwards as lost: the leave counts no
    /// longer, here or at Ana's. With the removed key.
    fn left_from_a_device_since_removed() -> (Person, Person, SpaceId, KeyId) {
        let [mut ana, mut dee, _, _] = four();
        let both = [(dee.id(), "Dee".to_owned())];
        let g = ana.core.create_group("Choir", "Ana", &both).unwrap();
        dee.takes(&g, &ana.all_of(&g));
        let joined = dee.says_reach(&g, false);
        ana.takes(&g, &[joined]);
        let mut lost = dee.second_device();
        ana.core.ingest_other(dee.id(), &dee.log()).unwrap();
        lost.takes(&g, &dee.all_of(&g));
        let (_, gone) = lost
            .core
            .write_entry(&g, relationship::leave_ops(&dee.id()))
            .unwrap();
        dee.takes(&g, std::slice::from_ref(&gone));
        ana.takes(&g, &[gone]);
        assert!(dee.space(&g).has_left(&dee.id()));
        assert!(ana.space(&g).has_left(&dee.id()));
        let key = lost.core.keys.key();
        let removal = standalone(&dee.log())
            .append(
                &dee.root,
                vec![cardinal_identity::IdentityOp::remove_key(key)],
            )
            .unwrap()
            .encode();
        dee.core.ingest_identity(&[removal], None).unwrap();
        ana.core.ingest_other(dee.id(), &dee.log()).unwrap();
        assert!(!dee.space(&g).has_left(&dee.id()), "the leave still counts");
        assert!(ana.core.shares(&dee.id(), &g), "Ana would not serve it");
        (ana, dee, g, key)
    }

    /// D81, after a recovery that kept none of the person's keys: what they
    /// left they left still. A leave a removed key signed is kept whenever
    /// it was written, so they are not in the group again, nor served it.
    #[test]
    fn a_leave_a_removed_key_signed_is_kept() {
        let (mut ana, mut dee, g, lost) = left_from_a_device_since_removed();
        let written = dee.core.keep_leaves(&[lost]).unwrap();
        assert_eq!(written.len(), 1);
        assert!(dee.space(&g).has_left(&dee.id()));
        ana.takes(&g, &[written[0].1.clone()]);
        assert!(ana.space(&g).has_left(&dee.id()));
        assert!(!ana.core.shares(&dee.id(), &g));
        // once is enough
        assert!(dee.core.keep_leaves(&[lost]).unwrap().is_empty());
    }

    /// The person's own keep of a lost device's work, up to when they lost
    /// it, keeps its leaves whenever they were written.
    #[test]
    fn a_keep_of_ordinary_work_keeps_the_leaves_after_the_point() {
        let (_ana, mut dee, g, lost) = left_from_a_device_since_removed();
        let (written, kept) = dee.core.keep_work(&lost, Some(1)).unwrap();
        assert_eq!((written.len(), kept), (1, 1));
        assert!(dee.space(&g).has_left(&dee.id()));
        assert!(dee.core.keep_leaves(&[lost]).unwrap().is_empty());
    }

    /// Dee's log after their guardians recovered it, keeping none of their
    /// keys, and a device the new root added, as a contact's device comes
    /// to hold it: the entries (the guardians' acts among them), that
    /// device's keys, and the log, to write as it would.
    fn recovered(
        dee: &Person,
        guardians: [&Person; 2],
    ) -> (Vec<Vec<u8>>, cardinal_identity::DeviceKeys, IdentityLog) {
        use cardinal_identity::{DeviceKeys, IdentityOp, Power};
        let mut log = standalone(&dee.log());
        let enc = dee.core.identity.as_ref().unwrap().enc.first();
        let named: Vec<_> = guardians.iter().map(|g| (g.id(), g.enc())).collect();
        log.set_guardians(&dee.root, &named, 2, 0, true, enc)
            .unwrap();
        let phrase = cardinal_crypto::RecoveryPhrase::from_entropy(&[42; 32]);
        let new_root = phrase.root_signing_key();
        let link = HybridKeyPair::generate();
        let policy = log.current_policy().unwrap();
        let rec = log
            .recover_entry(
                &log.recovery_parents(),
                &new_root,
                &[],
                link.public_key(),
                policy.entry,
                phrase.recovery_key_pair().public_key(),
            )
            .unwrap();
        let decision = rec.id();
        log.insert(rec).unwrap();
        let mut theirs: Vec<IdentityLog> = guardians.iter().map(|g| standalone(&g.log())).collect();
        for confirm in [false, true] {
            for (g, glog) in guardians.iter().zip(theirs.iter_mut()) {
                let gi = g.core.identity.as_ref().unwrap();
                let rec = log.guardian_record(&policy, &g.id(), &gi.enc).unwrap();
                let op = if confirm {
                    let r = log.recovery(&decision).unwrap();
                    let share = log.seal_share(&r, rec.share.as_ref().unwrap()).unwrap();
                    IdentityOp::confirm(decision, rec.position, rec.salt, Some(&share))
                } else {
                    IdentityOp::endorse(decision, rec.position, rec.salt)
                };
                glog.append(&g.core.keys.device.signing, vec![op]).unwrap();
                for e in glog.entries().cloned().collect::<Vec<_>>() {
                    let _ = log.attach(e);
                }
            }
        }
        assert!(log.state().in_effect.contains(&decision), "not in effect");
        let new = DeviceKeys::generate();
        log.add_key(&new_root, &new.request(&log.id(), Power::Admin), None)
            .unwrap();
        let mut all: Vec<Vec<u8>> = log.entries().map(IdentityEntry::encode).collect();
        for glog in &theirs {
            all.extend(glog.entries().map(IdentityEntry::encode));
        }
        (all, new, log)
    }

    /// Ana's log recovered by two guardians, keeping none of her keys, and
    /// a new device of hers that the new root added, holding the identity
    /// key, as `recover finish` leaves it; the log's entries, for others.
    fn recovered_device(ana: &Person, guardians: [&Person; 2]) -> (Person, Vec<Vec<u8>>) {
        use cardinal_identity::{IdentityOp, Power};
        let mut log = standalone(&ana.log());
        let enc = ana.core.identity.as_ref().unwrap().enc.first();
        let named: Vec<_> = guardians.iter().map(|g| (g.id(), g.enc())).collect();
        log.set_guardians(&ana.root, &named, 2, 0, true, enc)
            .unwrap();
        let phrase = cardinal_crypto::RecoveryPhrase::from_entropy(&[43; 32]);
        let new_root = phrase.root_signing_key();
        let link = HybridKeyPair::generate();
        let policy = log.current_policy().unwrap();
        let rec = log
            .recover_entry(
                &log.recovery_parents(),
                &new_root,
                &[],
                link.public_key(),
                policy.entry,
                phrase.recovery_key_pair().public_key(),
            )
            .unwrap();
        let decision = rec.id();
        log.insert(rec).unwrap();
        let mut theirs: Vec<IdentityLog> = guardians.iter().map(|g| standalone(&g.log())).collect();
        for confirm in [false, true] {
            for (g, glog) in guardians.iter().zip(theirs.iter_mut()) {
                let gi = g.core.identity.as_ref().unwrap();
                let rec = log.guardian_record(&policy, &g.id(), &gi.enc).unwrap();
                let op = if confirm {
                    let r = log.recovery(&decision).unwrap();
                    let share = log.seal_share(&r, rec.share.as_ref().unwrap()).unwrap();
                    IdentityOp::confirm(decision, rec.position, rec.salt, Some(&share))
                } else {
                    IdentityOp::endorse(decision, rec.position, rec.salt)
                };
                glog.append(&g.core.keys.device.signing, vec![op]).unwrap();
                for e in glog.entries().cloned().collect::<Vec<_>>() {
                    let _ = log.attach(e);
                }
            }
        }
        assert!(log.state().in_effect.contains(&decision), "not in effect");
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::at(dir.path());
        let keys = Arc::new(Keys::load_or_create(&paths.device_key()).unwrap());
        let mut core = Core::load(&paths, keys).unwrap();
        let request = core.keys.device.request(&log.id(), Power::Admin);
        log.add_key(&new_root, &request, enc).unwrap();
        let mut all: Vec<Vec<u8>> = log.entries().map(IdentityEntry::encode).collect();
        for glog in &theirs {
            all.extend(glog.entries().map(IdentityEntry::encode));
        }
        assert!(core.ingest_identity(&all, Some(ana.id())).unwrap().joined);
        let mut new = Person {
            _dir: dir,
            core,
            root: new_root,
        };
        for (id, log) in ana.others() {
            new.core.ingest_other(id, &log).unwrap();
        }
        (new, all)
    }

    /// Ana takes Cy out of a group on her phone and, where `confirmed`,
    /// confirms it on her laptop, which keeps it; she loses both, and her
    /// guardians recover her. The new device keeps what the person kept
    /// before the loss. Where `thief`, the phone, a thief's, also writes
    /// keeps of its own work in both spaces. Returns whether, for Bo, the
    /// successor stands with Cy out, and the same as the new device sees it.
    fn a_succession_after_a_recovery(confirmed: bool, thief: bool) -> (bool, bool) {
        let ([mut ana, mut bo, cy], g) = family();
        let store = cardinal_blob::MemStore::new();
        let mut laptop = ana.second_device();
        bo.core.ingest_other(ana.id(), &ana.log()).unwrap();
        laptop.takes(&g, &ana.all_of(&g));
        let s = ana
            .core
            .succeed(&store, &g, &[(bo.id(), WRITER)])
            .unwrap()
            .new;
        laptop.syncs(&ana, &g, &store);
        assert!(laptop.holds(&s), "the laptop follows");
        // The laptop asks its person, and the phone does not ask its own.
        assert_eq!(laptop.core.successions_to_confirm(&s), vec![g]);
        assert!(ana.core.successions_to_confirm(&s).is_empty());
        let listed = |p: &Person| {
            let all = crate::groups::list_of_by_name(&p.core);
            let mut one = all["groups"].as_array().unwrap().iter();
            let one = one.find(|x| x["group"] == hex::encode(s)).cloned();
            one.unwrap_or_else(|| panic!("{all}"))
        };
        assert_eq!(
            listed(&laptop)["confirm"],
            serde_json::json!([hex::encode(g)])
        );
        assert!(listed(&laptop)["moved"].is_object());
        if confirmed {
            let kept = laptop.core.keep_succession(&g).unwrap();
            assert_eq!(kept.len(), 2, "the succeed and the genesis");
            assert!(laptop.core.keep_succession(&g).unwrap().is_empty(), "once");
            assert!(laptop.core.successions_to_confirm(&s).is_empty());
            assert_eq!(listed(&laptop)["confirm"], serde_json::json!([]));
        }
        if thief {
            let phone = ana.core.keys.key();
            let succeed = *ana.space(&g).dag().heads().first().unwrap();
            for (space, listed) in [(g, vec![]), (g, vec![succeed]), (s, vec![]), (s, vec![s])] {
                let ident = ana.core.identity.as_ref().unwrap();
                let h = ana.core.spaces.get_mut(&space).unwrap();
                h.write_keeps(ident, &ana.core.keys, vec![SpaceOp::keep(phone, &listed)])
                    .unwrap();
            }
            bo.syncs(&ana, &s, &store);
        }
        bo.syncs(&ana, &g, &store);
        bo.syncs(&laptop, &g, &store);
        bo.syncs(&laptop, &s, &store);
        assert_eq!(bo.core.current(&g), s);
        let lost = [ana.core.keys.key(), laptop.core.keys.key()];
        let (g1, g2) = (Person::new(), Person::new());
        let (mut new, log) = recovered_device(&ana, [&g1, &g2]);
        bo.core.ingest_other(ana.id(), &log).unwrap();
        bo.core.follow(&store);
        // nothing kept yet: the succession does not count for now
        assert!(!bo.space(&g).ended(), "unkept, the old group stands");
        new.takes(&g, &bo.set_of(&g));
        new.takes(&s, &bo.set_of(&s));
        // as each space arrives: the old group first, then, once its
        // succession counts, the successor it follows to
        let mut written = new.core.keep_earlier_keeps(&lost).unwrap();
        new.syncs(&bo, &g, &store);
        if new.holds(&s) {
            new.takes(&s, &bo.set_of(&s));
            written.extend(new.core.keep_earlier_keeps(&lost).unwrap());
        }
        assert_eq!(written.len(), if confirmed { 2 } else { 0 });
        if !confirmed {
            // nor does the lost phone's ordinary work, kept, bring it back
            for space in [g, s] {
                if new.holds(&space) {
                    new.takes(&space, &bo.set_of(&space));
                }
            }
            let (more, _) = new.core.keep_work(&lost[0], None).unwrap();
            written.extend(more);
            written.extend(new.core.keep_leaves(&lost).unwrap());
        }
        for (space, bytes) in written {
            bo.takes(&space, &[bytes]);
        }
        bo.core.follow(&store);
        let stands = |p: &Person| {
            p.space(&g).ended()
                && p.space(&s).role_of(&cy.id()).is_none()
                && p.space(&s).owner() == Some(ana.id())
        };
        let for_bo = stands(&bo) && bo.core.current(&g) == s;
        (for_bo, stands(&new))
    }

    /// The designer's decision of 2026-11-22: after a recovery by
    /// guardians, a succession kept before the loss stands, and one
    /// nothing kept falls.
    #[test]
    fn a_succession_kept_before_the_loss_stands_after_a_recovery() {
        assert_eq!(a_succession_after_a_recovery(true, false), (true, true));
        assert_eq!(a_succession_after_a_recovery(false, false), (false, false));
    }

    /// D84: after a recovery by guardians, a group change another of the
    /// person's old devices confirmed before the loss stands, and the new
    /// device lists it for the person to undo. Undo is the owner putting it
    /// right: the group moves on again with Cy, whom the change dropped,
    /// back as he was. Nothing is asked of anyone. One nothing kept is not
    /// listed: it fell.
    #[test]
    fn a_change_kept_after_a_recovery_is_listed_and_can_be_undone() {
        for confirmed in [true, false] {
            let ([mut ana, mut bo, cy], g) = family();
            let store = cardinal_blob::MemStore::new();
            let mut laptop = ana.second_device();
            bo.core.ingest_other(ana.id(), &ana.log()).unwrap();
            laptop.takes(&g, &ana.all_of(&g));
            let s = ana
                .core
                .succeed(&store, &g, &[(bo.id(), WRITER)])
                .unwrap()
                .new;
            laptop.syncs(&ana, &g, &store);
            if confirmed {
                assert_eq!(laptop.core.keep_succession(&g).unwrap().len(), 2);
            }
            bo.syncs(&ana, &g, &store);
            bo.syncs(&laptop, &g, &store);
            bo.syncs(&laptop, &s, &store);
            let lost = [ana.core.keys.key(), laptop.core.keys.key()];
            // before the recovery, nothing is listed: no key is removed
            assert!(laptop.core.kept_after_recovery(&[]).is_empty());
            let (g1, g2) = (Person::new(), Person::new());
            let (mut new, log) = recovered_device(&ana, [&g1, &g2]);
            bo.core.ingest_other(ana.id(), &log).unwrap();
            new.takes(&g, &bo.set_of(&g));
            new.takes(&s, &bo.set_of(&s));
            let mut written = new.core.keep_earlier_keeps(&lost).unwrap();
            new.syncs(&bo, &g, &store);
            if new.holds(&s) {
                new.takes(&s, &bo.set_of(&s));
                written.extend(new.core.keep_earlier_keeps(&lost).unwrap());
            }
            let kept = new.core.kept_after_recovery(&lost);
            if !confirmed {
                assert!(kept.is_empty(), "nothing kept it, so it fell: {kept:?}");
                continue;
            }
            assert_eq!(kept, vec![(g, s)]);
            let c = crate::groups::kept_change_json(&new.core, &g, &s, None).unwrap();
            assert_eq!(c["taken_out"], serde_json::json!(["Cy"]), "{c}");
            assert_eq!(c["can_undo"], true);
            assert!(c["undo"].as_str().unwrap().contains("adds back Cy"), "{c}");
            // the undo: Cy back, as a writer, as before
            let undo = new.core.undo_of(&s).unwrap();
            assert_eq!(undo.out, vec![(cy.id(), WRITER)]);
            let now = new.core.current(&s);
            assert_eq!(now, s);
            let named = undo_named(new.space(&s), &undo).unwrap();
            assert!(named.contains(&(cy.id(), WRITER)), "{named:?}");
            assert!(named.contains(&(bo.id(), WRITER)), "{named:?}");
            let again = new.core.succeed(&store, &s, &named).unwrap().new;
            assert_eq!(new.space(&again).role_of(&cy.id()), Some(WRITER));
            assert_eq!(new.space(&again).owner(), Some(ana.id()));
            // once undone, there is nothing left to undo
            let err = undo_named(new.space(&again), &undo).unwrap_err();
            assert!(format!("{err}").contains("nothing of that change"), "{err}");
            // the change is still listed, until the person dismisses it
            assert_eq!(new.core.kept_after_recovery(&lost), vec![(g, s)]);
            drop(written);
        }
    }

    /// An undo of a role change gives the role before back, to whoever
    /// still has the one the change gave, and to nobody else.
    #[test]
    fn undoing_a_role_change_gives_the_role_back() {
        let ([ana, bo, cy], g) = family();
        let sp = ana.space(&g);
        let undo = Undo {
            out: vec![],
            roles: vec![(bo.id(), ADMIN, WRITER), (cy.id(), ADMIN, READER)],
        };
        // Bo is a writer, as the change made him: he is an admin again. Cy
        // is not a reader now, so his role is not touched.
        let named = undo_named(sp, &undo).unwrap();
        assert!(named.contains(&(bo.id(), ADMIN)), "{named:?}");
        assert!(named.contains(&(cy.id(), WRITER)), "{named:?}");
    }

    /// The review of 2026-11-22: an OK keeps only the moves the person
    /// was shown. The phone moves a group twice; the laptop shows the
    /// first, and the second arrives before its person says OK to it.
    #[test]
    fn an_ok_keeps_only_the_moves_the_person_saw() {
        let ([mut ana, bo, _cy], g) = family();
        let store = cardinal_blob::MemStore::new();
        let mut laptop = ana.second_device();
        laptop.takes(&g, &ana.all_of(&g));
        let s = ana
            .core
            .succeed(&store, &g, &[(bo.id(), WRITER)])
            .unwrap()
            .new;
        laptop.syncs(&ana, &g, &store);
        assert!(laptop.holds(&s));
        let listed = |p: &Person, id: &SpaceId| {
            let all = crate::groups::list_of_by_name(&p.core);
            let mut one = all["groups"].as_array().unwrap().iter();
            let one = one.find(|x| x["group"] == hex::encode(id)).cloned();
            one.unwrap_or_else(|| panic!("{all}"))
        };
        let shown = listed(&laptop, &s)["to_confirm"].clone();
        assert_eq!(shown.as_array().unwrap().len(), 1, "{shown}");
        assert_eq!(shown[0]["group"], hex::encode(g));
        assert_eq!(shown[0]["to"], hex::encode(s));
        assert_eq!(shown[0]["by"], "You");
        // the second move arrives before the person says OK
        let s2 = ana
            .core
            .succeed(&store, &s, &[(bo.id(), WRITER)])
            .unwrap()
            .new;
        laptop.syncs(&ana, &s, &store);
        assert!(laptop.holds(&s2));
        let now = listed(&laptop, &s2)["to_confirm"].clone();
        let olds: Vec<&str> = now
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["group"].as_str().unwrap())
            .collect();
        assert_eq!(olds, [hex::encode(s), hex::encode(g)], "nearest first");
        assert_eq!(listed(&laptop, &s2)["confirm"], serde_json::json!(olds));
        // the OK the person gave to what they saw keeps that alone
        let kept = laptop.core.confirm_moves(&s2, &[g]).unwrap();
        assert_eq!(kept.len(), 2, "the first succeed and its genesis");
        assert_eq!(laptop.core.successions_to_confirm(&s2), vec![s]);
        assert!(
            listed(&laptop, &s2)["moved"].is_object(),
            "still to confirm"
        );
        // a move not on the way confirms nothing
        assert!(laptop
            .core
            .confirm_moves(&s2, &[[9; 32]])
            .unwrap()
            .is_empty());
        let kept = laptop.core.confirm_moves(&s2, &[s]).unwrap();
        assert_eq!(kept.len(), 2);
        assert!(laptop.core.successions_to_confirm(&s2).is_empty());
    }

    /// The review of 2026-11-23: a move is the group it left and the one
    /// it went to. Ana's main device and her phone each move the group
    /// before hearing of the other. The laptop is shown the first move,
    /// and the phone's arrives before the person says OK: named by both,
    /// the move shown is kept, and not the other; named by the group it
    /// left alone, which is now either, it is refused.
    #[test]
    fn a_move_is_named_by_where_it_went_too() {
        let ([mut ana, bo, _cy], g) = family();
        let store = cardinal_blob::MemStore::new();
        let mut phone = ana.second_device();
        let mut laptop = ana.second_device();
        phone.takes(&g, &ana.all_of(&g));
        laptop.takes(&g, &ana.all_of(&g));
        let s1 = ana
            .core
            .succeed(&store, &g, &[(bo.id(), WRITER)])
            .unwrap()
            .new;
        let s2 = phone
            .core
            .succeed(&store, &g, &[(bo.id(), WRITER)])
            .unwrap()
            .new;
        laptop.syncs(&ana, &g, &store);
        assert!(laptop.holds(&s1));
        let all = crate::groups::list_of_by_name(&laptop.core);
        let mut one = all["groups"].as_array().unwrap().iter();
        let shown = one.find(|x| x["group"] == hex::encode(s1)).unwrap()["to_confirm"].clone();
        assert_eq!(shown[0]["group"], hex::encode(g), "{shown}");
        assert_eq!(shown[0]["to"], hex::encode(s1), "{shown}");
        assert_eq!(laptop.core.successions_to_confirm(&s1), vec![g]);
        // before the person answers, the phone's move arrives
        laptop.syncs(&phone, &g, &store);
        assert_eq!(laptop.core.moves_to_confirm(&s1), vec![(g, s1)]);
        // by the group it left alone: either move, so neither
        let e = laptop.core.confirm_moves(&s1, &[g]).unwrap_err();
        assert!(e.to_string().contains("more than one place"), "{e}");
        // the other move is not on the way to this group
        assert!(laptop
            .core
            .confirm_moves_to(&s1, &[(g, s2)])
            .unwrap()
            .is_empty());
        let kept = laptop.core.confirm_moves_to(&s1, &[(g, s1)]).unwrap();
        assert_eq!(kept.len(), 2, "the first succeed and its genesis");
        assert!(laptop.core.moves_to_confirm(&s1).is_empty());
        let g_space = laptop.space(&g);
        let succeed_of = |to: SpaceId| {
            let dag = g_space.dag();
            dag.log_order().iter().copied().find(|x| {
                dag.get(x).is_some_and(|e| {
                    e.ops().iter().any(|o| {
                        matches!(o.body(), SpaceOpBody::Succeed { successor, .. } if *successor == to)
                    })
                })
            })
        };
        let (k1, k2) = (succeed_of(s1).unwrap(), succeed_of(s2).unwrap());
        let me = laptop.core.keys.key();
        let kept_by_laptop = |x: &EntryId| {
            let dag = g_space.dag();
            dag.log_order().iter().any(|y| {
                dag.get(y).is_some_and(|e| {
                    e.signer() == me
                        && e.ops().iter().any(|o| {
                            matches!(o.body(), SpaceOpBody::Keep { entries, .. } if entries.contains(x))
                        })
                })
            })
        };
        assert!(kept_by_laptop(&k1) && !kept_by_laptop(&k2));
    }

    /// The review of 2026-11-22: a thief's phone that moves a group and
    /// then keeps its own work, in the old group and the new, keeps
    /// nothing. Only a keep another device wrote survives a recovery; the
    /// laptop's confirmation still does, beside the thief's keeps.
    #[test]
    fn a_device_s_keep_of_its_own_succession_does_not_survive_a_recovery() {
        assert_eq!(a_succession_after_a_recovery(false, true), (false, false));
        assert_eq!(a_succession_after_a_recovery(true, true), (true, true));
    }

    /// The narrow path after a recovery by guardians (`hosts.md#restore`,
    /// D80, D81): a device the new root added may sync, beside its
    /// relationship with this person, a space its person started before
    /// it with a key it removed, set aside, so that a keep of theirs can
    /// reach it. Not a space someone else started, nor a successor, nor a
    /// genesis already witnessed; and no other device of theirs.
    #[test]
    fn the_narrow_path_after_a_recovery_takes_only_what_the_person_started() {
        let [mut ana, mut dee, g1, g2] = four();
        let store = cardinal_blob::MemStore::new();
        let to_ana = [(ana.id(), "Ana".to_owned())];
        let started = dee.core.create_group("Dee's", "Dee", &to_ana).unwrap();
        let kept = dee.core.create_group("Kept", "Dee", &to_ana).unwrap();
        let old = dee.core.create_group("Old", "Dee", &to_ana).unwrap();
        let to_dee = [(dee.id(), "Dee".to_owned())];
        let anas = ana.core.create_group("Ana's", "Ana", &to_dee).unwrap();
        for s in [started, kept, old] {
            ana.takes(&s, &dee.all_of(&s));
        }
        dee.takes(&anas, &ana.all_of(&anas));
        let successor = dee
            .core
            .succeed(&store, &old, &[(ana.id(), WRITER)])
            .unwrap()
            .new;
        ana.syncs(&dee, &old, &store);
        ana.syncs(&dee, &successor, &store);
        assert!(ana.holds(&successor));
        let device = dee.core.keys.key();

        let (entries, new, log) = recovered(&dee, [&g1, &g2]);
        assert!(ana.core.ingest_other(dee.id(), &entries).unwrap());
        let unwitnessed = |p: &Person, s: &SpaceId| p.space(s).validity().unwitnessed.contains(s);
        for s in [started, kept, successor] {
            assert!(unwitnessed(&ana, &s), "{} still counts", short(&s));
        }
        assert!(ana.core.recovered_owns(&dee.id(), &new.key(), &started));
        // a device the new root did not add
        assert!(!ana.core.recovered_owns(&dee.id(), &device, &started));
        // a space someone else started
        assert!(!ana.core.recovered_owns(&dee.id(), &new.key(), &anas));
        // a successor
        assert!(!ana.core.recovered_owns(&dee.id(), &new.key(), &successor));
        // a genesis already witnessed: here by a keep of the new device's
        let sp = ana
            .core
            .spaces
            .get_mut(&kept)
            .unwrap()
            .space
            .as_mut()
            .unwrap();
        sp.write_keeps(&log, &new.signing, vec![SpaceOp::keep(device, &[kept])])
            .unwrap();
        assert!(!unwitnessed(&ana, &kept));
        assert!(!ana.core.recovered_owns(&dee.id(), &new.key(), &kept));
    }

    /// Nor is a device the narrow path's where no recovery took place: one
    /// the person added with their words, after removing the device that
    /// started a space, takes nothing by it.
    #[test]
    fn a_device_no_recovery_added_takes_nothing_by_the_narrow_path() {
        use cardinal_identity::{DeviceKeys, IdentityOp, Power};
        let [mut ana, mut dee, _, _] = four();
        let to_ana = [(ana.id(), "Ana".to_owned())];
        let started = dee.core.create_group("Dee's", "Dee", &to_ana).unwrap();
        ana.takes(&started, &dee.all_of(&started));
        let mut log = standalone(&dee.log());
        let new = DeviceKeys::generate();
        log.add_key(&dee.root, &new.request(&dee.id(), Power::Admin), None)
            .unwrap();
        log.append(&dee.root, vec![IdentityOp::remove_key(dee.core.keys.key())])
            .unwrap();
        let entries: Vec<Vec<u8>> = log.entries().map(IdentityEntry::encode).collect();
        ana.core.ingest_other(dee.id(), &entries).unwrap();
        let sp = ana.space(&started);
        assert!(sp.validity().unwitnessed.contains(&started));
        assert!(!ana.core.recovered_owns(&dee.id(), &new.key(), &started));
    }

    /// D89, the Test Group as it was left: Daniel owns it and left it with
    /// nobody else an admin. Kids and Claude go on writing, under a key
    /// that is not his. A leave takes no role away, so he adds himself
    /// back, and has accepted it by doing so; whoever writes next starts a
    /// key that is his too, and he reads what was written while he was
    /// away.
    #[test]
    fn an_owner_who_left_adds_themselves_back() {
        let [mut daniel, mut kids, mut claude, _] = four();
        let both = [
            (kids.id(), "Kids".to_owned()),
            (claude.id(), "Claude".to_owned()),
        ];
        let g = daniel
            .core
            .create_group("Test Group", "Daniel", &both)
            .unwrap();
        for who in [&mut kids, &mut claude] {
            who.takes(&g, &daniel.all_of(&g));
        }
        let hi = kids.says(&g, "hi");
        daniel.takes(&g, std::slice::from_ref(&hi));
        claude.takes(&g, &[hi]);
        let (_, gone) = daniel
            .core
            .write_entry(&g, relationship::leave_ops(&daniel.id()))
            .unwrap();
        kids.takes(&g, std::slice::from_ref(&gone));
        claude.takes(&g, &[gone]);
        for who in [&kids, &claude] {
            assert!(who.space(&g).has_left(&daniel.id()));
            // nobody left in it can add anyone
            let admins = group::members(who.space(&g));
            let able = admins.iter().filter(|m| !m.left && m.role >= ADMIN);
            assert_eq!(able.count(), 0);
        }
        assert!(kids.core.left_member(&daniel.id(), &g));
        assert!(!kids.core.shares(&daniel.id(), &g));
        let away = kids.says(&g, "while he was away");
        claude.takes(&g, std::slice::from_ref(&away));
        daniel.takes(&g, std::slice::from_ref(&away));
        assert_eq!(daniel.said(&g), ["hi"], "a key not his");

        // still the owner, he adds himself back
        assert_eq!(daniel.role(&g, &daniel), Some(OWNER));
        let (_, back) = daniel
            .core
            .write_entry(&g, vec![SpaceOp::add_member(daniel.id(), ADMIN)])
            .unwrap();
        assert!(!daniel.space(&g).has_left(&daniel.id()));
        assert!(daniel.space(&g).accepted_by(&daniel.id()));
        assert!(daniel.core.is_joined(&g));
        kids.takes(&g, std::slice::from_ref(&back));
        claude.takes(&g, &[back]);
        for who in [&kids, &claude] {
            assert!(!who.space(&g).has_left(&daniel.id()));
            assert_eq!(who.role(&g, &daniel), Some(OWNER));
            assert!(who.core.shares(&daniel.id(), &g));
        }
        assert!(!kids.core.left_member(&daniel.id(), &g));
        let welcome = kids.says(&g, "welcome back");
        claude.takes(&g, std::slice::from_ref(&welcome));
        daniel.takes(&g, &kids.all_of(&g));
        assert_eq!(daniel.said(&g), ["hi", "while he was away", "welcome back"]);
        let thanks = daniel.says(&g, "thanks");
        kids.takes(&g, std::slice::from_ref(&thanks));
        claude.takes(&g, &[thanks]);
        assert_eq!(claude.said(&g).last().unwrap(), "thanks");
    }

    /// D89: a device notes which members of a group it passed messages
    /// between, and only members, and not its own person.
    #[test]
    fn passing_on_between_members_is_noted() {
        let [mut daniel, mut kids, claude, other] = four();
        let both = [
            (kids.id(), "Kids".to_owned()),
            (claude.id(), "Claude".to_owned()),
        ];
        let g = daniel
            .core
            .create_group("Test Group", "Daniel", &both)
            .unwrap();
        kids.takes(&g, &daniel.all_of(&g));
        daniel.core.note_relayed(&g, &kids.id(), &claude.id());
        daniel.core.note_relayed(&g, &claude.id(), &kids.id());
        daniel.core.note_relayed(&g, &kids.id(), &other.id());
        daniel.core.note_relayed(&g, &kids.id(), &daniel.id());
        let pairs = daniel.core.relayed_for(&g);
        assert_eq!(pairs.len(), 1, "{pairs:?}");
        let (a, b) = pairs[0];
        assert!([a, b].contains(&kids.id()) && [a, b].contains(&claude.id()));
        // a relationship is no group
        let rel = *kids.core.spaces.keys().find(|k| **k != g).unwrap();
        kids.core.note_relayed(&rel, &daniel.id(), &claude.id());
        assert!(kids.core.relayed_for(&rel).is_empty());
    }

    // ---- light holders (`state.md#light-holders`) ----

    /// Ana and Bo, who have said `n` things to each other.
    fn talked(n: usize) -> (Person, Person, SpaceId) {
        let (mut ana, mut bo) = (Person::new(), Person::new());
        ana.meets(&bo);
        bo.meets(&ana);
        let (id, genesis) = ana.core.create_relationship(&bo.id()).unwrap();
        bo.core.accept_relationship(&genesis, &ana.id()).unwrap();
        for i in 0..n {
            let (from, to) = if i % 2 == 0 {
                (&mut ana, &mut bo)
            } else {
                (&mut bo, &mut ana)
            };
            let e = from.says(&id, &format!("message {i}, with a little more to it"));
            to.core.ingest_space(id, &[e]).unwrap();
        }
        (ana, bo, id)
    }

    fn log_bytes(p: &Person, id: &SpaceId) -> u64 {
        p.core.spaces[id].bytes_here()
    }

    #[test]
    fn a_light_device_keeps_less_and_starts_again_where_it_was() {
        let (mut ana, mut bo, id) = talked(300);
        let before = log_bytes(&ana, &id);
        let said = ana.said(&id);
        let written = ana.core.go_light(&id).unwrap();
        // its checkpoint goes to Bo like any entry, and holds for him
        assert_eq!(written.len(), 1);
        bo.core.ingest_space(id, &written).unwrap();
        let h = &ana.core.spaces[&id];
        let l = h.light().unwrap();
        assert!(l.skeletons > 250, "{l:?}");
        assert_eq!(l.stale, None);
        let cp = l.checkpoint.unwrap();
        assert_eq!(
            bo.space(&id).check_checkpoint(&cp),
            cardinal_space::Checked::Holds
        );
        let after = log_bytes(&ana, &id);
        assert!(after < before, "{after} against {before}");
        assert_eq!(ana.said(&id), said);
        // what it holds by id stays in its set, and is not given out
        let by_id = h.space.as_ref().unwrap().held_by_id();
        assert_eq!(by_id.len(), l.by_id);
        for sid in &by_id {
            assert!(ana.core.has(&id, sid));
            assert!(ana.core.get(&id, sid).is_none());
        }
        // a restart reads it back as it was
        let paths = Paths::at(ana._dir.path());
        let again = Core::load(&paths, ana.core.keys.clone()).unwrap();
        let back = &again.spaces[&id];
        assert_eq!(back.light(), ana.core.spaces[&id].light());
        let a = back.space.as_ref().unwrap();
        let b = ana.space(&id);
        assert_eq!(a.state().canonical(), b.state().canonical());
        assert_eq!(a.validity().valid, b.validity().valid);
        assert_eq!(a.heads(), b.heads());
        assert_eq!(back.set_len(), ana.core.spaces[&id].set_len());
        // and it goes on: what Bo says next is applied on the checkpoint
        let e = bo.says(&id, "after the checkpoint");
        ana.core.ingest_space(id, &[e]).unwrap();
        assert_eq!(ana.said(&id).last().unwrap(), "after the checkpoint");
        assert_eq!(ana.said(&id), bo.said(&id));
        let mine = ana.says(&id, "light, and talking");
        bo.core.ingest_space(id, &[mine]).unwrap();
        assert_eq!(ana.said(&id), bo.said(&id));
        assert_eq!(
            ana.space(&id).state().canonical(),
            bo.space(&id).state().canonical()
        );
    }

    #[test]
    fn a_light_device_fetches_its_whole_history_back() {
        let (mut ana, bo, id) = talked(100);
        ana.core.go_light(&id).unwrap();
        let set_before = ana.core.spaces[&id].set_len();
        assert!(ana.core.fetch_whole(&id));
        let h = &ana.core.spaces[&id];
        let by_id = h.space.as_ref().unwrap().held_by_id();
        assert_eq!(h.set_len(), set_before - by_id.len());
        // reconciling with Bo gives it what it lacks
        let lacking: Vec<Vec<u8>> = bo
            .all_of(&id)
            .into_iter()
            .filter(|b| by_id.contains(blake3::hash(b).as_bytes()))
            .collect();
        assert_eq!(lacking.len(), by_id.len());
        ana.core.ingest_space(id, &lacking).unwrap();
        let h = &ana.core.spaces[&id];
        assert!(h.light().is_none());
        assert!(!h.fetching);
        assert!(!h.light_at.exists());
        assert_eq!(h.set_len(), set_before);
        assert_eq!(
            ana.space(&id).state().canonical(),
            bo.space(&id).state().canonical()
        );
        // a restart finds it full
        let paths = Paths::at(ana._dir.path());
        let again = Core::load(&paths, ana.core.keys.clone()).unwrap();
        assert!(again.spaces[&id].light().is_none());
    }

    #[test]
    fn a_light_file_that_does_not_fit_is_dropped_and_the_history_fetched() {
        let (mut ana, bo, id) = talked(60);
        ana.core.go_light(&id).unwrap();
        let by_id = ana.core.spaces[&id].space.as_ref().unwrap().held_by_id();
        // what it kept is lost, as on a damaged disk: the frontier's own
        // entry is no longer in the file
        let at = ana.core.spaces[&id].light_at.clone();
        let bytes = std::fs::read(&at).unwrap();
        let mut parts = cardinal_space::LightParts::decode(&bytes, id).unwrap();
        parts.frontier = vec![[7; 32]];
        std::fs::write(&at, parts.encode()).unwrap();
        let paths = Paths::at(ana._dir.path());
        let mut again = Core::load(&paths, ana.core.keys.clone()).unwrap();
        let h = &again.spaces[&id];
        assert!(h.light().is_none());
        assert!(!at.exists());
        for sid in &by_id {
            assert!(!again.has(&id, sid), "it fetches what it held by id");
        }
        let lacking: Vec<Vec<u8>> = bo
            .all_of(&id)
            .into_iter()
            .filter(|b| by_id.contains(blake3::hash(b).as_bytes()))
            .collect();
        again.ingest_space(id, &lacking).unwrap();
        let sp = again.spaces[&id].space.as_ref().unwrap();
        assert_eq!(sp.state().canonical(), bo.space(&id).state().canonical());
    }

    #[test]
    fn a_late_entry_makes_a_light_device_fetch() {
        let (mut ana, mut bo, id) = talked(40);
        // Bo writes while away from Ana, who says something too, and goes
        // light meanwhile
        let late = bo.says(&id, "written while away");
        let hers = ana.says(&id, "and meanwhile");
        ana.core.go_light(&id).unwrap();
        bo.core.ingest_space(id, &[hers]).unwrap();
        let out = ana.core.ingest_space(id, &[late]).unwrap();
        let h = &ana.core.spaces[&id];
        assert!(matches!(
            h.light().unwrap().stale,
            Some(cardinal_space::Stale::NotAfter(_))
        ));
        // it fetches at once: reconciling with the sender again
        assert!(h.fetching);
        assert!(out.missing_parents);
        let by_id = h.space.as_ref().unwrap().held_by_id();
        let lacking: Vec<Vec<u8>> = bo
            .all_of(&id)
            .into_iter()
            .filter(|b| by_id.contains(blake3::hash(b).as_bytes()))
            .collect();
        ana.core.ingest_space(id, &lacking).unwrap();
        assert!(ana.core.spaces[&id].light().is_none());
        assert_eq!(ana.said(&id), bo.said(&id));
        assert!(ana.said(&id).contains(&"written while away".to_owned()));
    }
}
