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
use cardinal_space::entry::{key_mark, mark_of, KeyMark, NodeKind};
use cardinal_space::relationship;
use cardinal_space::{Profile, SealedEntry, Space, SpaceId, SpaceOp, SpaceOpBody, ROOT};
use cardinal_sync::{identity_log_label, MemSet, SetStore};

use crate::applog::{AppendLog, Loc};
use crate::keys::Keys;
use crate::paths::Paths;

mod deleted;
mod for_others;
mod journal;
mod locked_out;
mod names;
mod old;
#[cfg(test)]
mod seen_tests;
mod succession;
mod waiting;
pub use deleted::Back;
pub use for_others::{Gone, KeptMember};
pub use journal::OldSeen;
pub use locked_out::{Judged, LockedOut, Notice};
pub use names::{
    last_self_given, match_key, Heard, NameIndex, NameMatch, PersonNames, SelfName, Source,
};
#[cfg(test)]
use succession::ops_hash;
pub use succession::{undo_named, CarriedOver, LastCall, Notes, Offered, Succeeded, Undo};

/// The account-space secret holding the discovery secret.
pub const DISCOVERY_PURPOSE: &str = "discovery";

/// Largest total op size put in one entry; sealed entries may not exceed
/// 256 KiB.
pub const MAX_ENTRY_OPS_BYTES: usize = 96 * 1024;

/// What is kept free in an entry that says something of every member, beyond
/// what is counted: its own fields and their encodings, the epochs it
/// supersedes, and someone another admin adds at the same moment.
const SPARE: usize = 16 * 1024;

/// What an epoch key wrapped for `members` identities takes in an entry:
/// each wrap as this suite seals it, about 1.2 KB, and the nine bytes that
/// name the key its writer knew (D354).
fn wraps_size(members: usize) -> usize {
    static WRAP: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    let wrap = *WRAP.get_or_init(|| {
        let k = HybridKeyPair::generate();
        cardinal_space::EpochKey::generate()
            .wrap(k.public_key())
            .to_record()
            .encode()
            .len()
    });
    members * (wrap + 4 + 9)
}

/// Whether a rotation wrapping an epoch key for `members` identities fits
/// in one sealed entry of at most 256 KiB, with room for the rest of the
/// entry (`spaces.md#distribution`, D175). 200 members fit; 220 do not.
pub fn rotation_fits(members: usize) -> bool {
    wraps_size(members) + SPARE <= cardinal_space::entry::MAX_SEALED_SIZE
}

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

    /// Opens the encryption keys this device holds, checking each seal it
    /// opens (`identity.md#the-identity-encryption-key`, "Checking").
    /// Returns whether one was wrong and this device should put it right.
    fn refresh_keys(&mut self, keys: &Keys) -> bool {
        let held = self.log.open_keys(&keys.device);
        // a seal that was wrong, or a key this device holds that the
        // current key's chain does not reach (D196)
        let repair = held.needs_repair() || held.holds_unreached_tip();
        for e in &held.wrong {
            tracing::warn!(
                "an identity key sealed in entry {} is not the key it claims to be",
                short(e)
            );
        }
        if held.keys.is_empty() {
            tracing::warn!("cannot open the identity encryption key yet");
        } else {
            if held.holds_unreached_tip() && held.wrong.is_empty() {
                tracing::info!(
                    "an identity key this device holds is not reached from the current one: \
                     writing the next, chaining every key held (D196)"
                );
            }
            self.enc = held.keys;
        }
        repair
    }

    /// What an admin device does when a seal was wrong, or when it holds a
    /// key the current key's chain does not reach (D196): write a fresh
    /// encryption key whose chain carries every key it holds, and tell the
    /// person. Returns whether it wrote one.
    fn repair_keys(&mut self, keys: &Keys) -> bool {
        let me = keys.device.key();
        let st = self.state();
        // ambiguous, the key stays the one from before the cut: a fresh
        // one would not count, and would be wrapped to every root in
        // effect (`identity.md#contested-identities`)
        if st.is_ambiguous()
            || st
                .power(&me)
                .is_none_or(|p| p < cardinal_identity::Power::Admin)
        {
            tracing::warn!(
                "a key sealed in your identity is not the key it claims to be, or an earlier \
                 key is not reached from the current one; an admin device will replace it"
            );
            return false;
        }
        let fresh = HybridKeyPair::generate();
        let written = self
            .log
            .repair_encryption_key(&keys.device.signing, &fresh, &self.enc)
            .map_err(anyhow::Error::from)
            .and_then(|e| self.record_own(&e));
        match written {
            Ok(()) => {
                tracing::warn!(
                    "this device replaced the identity's encryption key with one that carries \
                     every earlier key it holds: a seal was not the key it claimed to be, or an \
                     earlier key was not reached from the current one"
                );
                self.refresh_keys(keys);
                true
            }
            Err(e) => {
                tracing::warn!("cannot replace a wrongly sealed identity key: {e:#}");
                false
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
            let e = match self.log.decode_entry(bytes) {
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
                Ok(Inserted::Duplicate) | Ok(Inserted::Held(_)) => {}
                Ok(Inserted::Added(placed)) => {
                    changed = true;
                    // Stored only once its parents are here, with those
                    // it was the last missing parent of: an entry waiting
                    // is held, not kept (`sync.md#fetching-objects`).
                    if own {
                        for p in placed {
                            let Some(e) = self.log.get(&p) else { continue };
                            self.set.insert(p);
                            to_store.push(if p == id { bytes.clone() } else { e.encode() });
                        }
                    }
                }
                Err(err) => {
                    tracing::warn!("rejected identity entry {}: {err}", short(&id));
                    continue;
                }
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
            let e = self.log.decode_entry(b)?;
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
            // a log held unjudged keeps entries of another suite (D118)
            let Ok(e) = self.log.decode_entry(bytes) else {
                continue;
            };
            if self.set.contains_id(&e.id()) {
                continue;
            }
            let id = e.id();
            let own = e.identity() == self.log.id();
            match self.log.insert_any(e) {
                Ok(Inserted::Added(placed)) => {
                    changed = true;
                    // kept once its parents are here, as in [`Identity::ingest`]
                    if own {
                        for p in placed {
                            let Some(e) = self.log.get(&p) else { continue };
                            let b = if p == id { bytes.clone() } else { e.encode() };
                            self.keep(p, &b)?;
                        }
                    }
                }
                Ok(Inserted::Held(_)) | Ok(Inserted::Duplicate) | Err(_) => {}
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
    root: &cardinal_crypto::RootKey,
) -> anyhow::Result<Vec<(Vec<u8>, [u8; 32])>> {
    let identity = log.id();
    let identity = &identity;
    let st = log.state();
    if st.power(&root.fingerprint()) != Some(cardinal_identity::Power::Root) {
        anyhow::bail!(
            "the recovery is not in effect on that device yet: your guardians have not all \
             confirmed it, or their confirmations have not reached it"
        );
    }
    let recovery = log
        .recoveries()
        .into_iter()
        .find(|r| r.root == root.fingerprint() && st.in_effect.contains(&r.entry))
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
        .request(identity, cardinal_identity::Power::Admin)?;
    let added = log.add_key(root, &request, Some(&current))?;
    let fresh = HybridKeyPair::generate();
    let rotated = log.set_encryption_key(root, &fresh, std::slice::from_ref(&current))?;
    // and, as any device added, it lists its space key of every suite it
    // implements, each alone in an entry (D187)
    let mut out = vec![
        (added.encode(), added.id()),
        (rotated.encode(), rotated.id()),
    ];
    for suite in cardinal_identity::suites::space_suites() {
        let listed = log.list_space_key_in(&keys.device, &suite)?;
        out.push((listed.encode(), listed.id()));
    }
    Ok(out)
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

/// A member this device knows to be frozen ([`Core::frozen_members`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrozenMember {
    /// Their identity.
    pub who: [u8; 32],
    /// Whom their valid `add_member` entries added.
    pub added: Vec<[u8; 32]>,
    /// Whether they own the space.
    pub owner: bool,
}

/// What removing one of the person's keys leaves, for them to be shown
/// ([`Core::before_removing`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Removal {
    /// Keys in effect that the key added.
    pub keys: Vec<KeyId>,
    /// Its identity log entries nothing else built on, oldest first.
    pub unbuilt_on: Vec<EntryId>,
    /// Members it added, by space.
    pub members: Vec<(SpaceId, [u8; 32])>,
}

/// Why someone's keys can no longer be relied on, as far as this device
/// knows (`identity.md#contested-identities`, `#frozen-identities`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Untrusted {
    /// More than one root is in effect: two holders of the recovery
    /// words each replaced it, and the guardians are to decide.
    Contested,
    /// A conflict nobody is above: it is permanent.
    Frozen,
}

impl Untrusted {
    /// What a device shows of someone else, by the name the person has
    /// for them.
    pub fn said_of(self, name: &str) -> String {
        match self {
            Untrusted::Frozen => format!(
                "{name} can no longer be trusted: what comes from their devices may not \
                 be from them. The way on is for {name} to start again, recognized in \
                 person"
            ),
            Untrusted::Contested => format!(
                "{name} is contested: two people hold their recovery words and each \
                 replaced them; their guardians are to decide which is {name}"
            ),
        }
    }

    /// What a device shows its person of their own identity.
    pub fn said_of_own(self) -> String {
        match self {
            Untrusted::Frozen => "Your contacts can no longer trust what comes from you: two \
                people hold your recovery words and each replaced them, and there are no \
                guardians to decide which is you. Nothing you write or offer from now on is \
                taken, and your devices make no new space and start no new key for one; \
                what you have stays readable. The way on is to start again, and have each \
                contact recognize you in person"
                .to_owned(),
            Untrusted::Contested => "You are contested: two people hold your recovery words \
                and each replaced them; your guardians are to decide which is you. What you \
                write and offer waits until they do. If a device of yours that manages the \
                others was stolen, ask your guardians now: only their recovery removes it"
                .to_owned(),
        }
    }
}

/// What this device held when an epoch reached it, which is when it first
/// held the epoch's key: each member's encryption key, and whom it knew to
/// be frozen or contested (`spaces.md#when-to-rotate`). Nothing in a space says whom an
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
    /// Whom this device knew to be contested (`spaces.md#a-contest`).
    #[serde(default)]
    contested: BTreeSet<String>,
}

impl Reached {
    /// What this device holds now of the members of a space who have not
    /// left: the others are given no epoch, whatever becomes of their keys.
    fn now(space: &Space, logs: &[Arc<IdentityState>], me: [u8; 32]) -> Reached {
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
            } else if st.contested && who != me {
                // a person does not leave themselves out
                now.contested.insert(hex::encode(who));
            }
        }
        now
    }

    /// Whether this record leaves `who` out: frozen or contested.
    fn leaves_out(&self, who: &String) -> bool {
        self.frozen.contains(who) || self.contested.contains(who)
    }

    /// Whether a new epoch is due for what changed since: the encryption
    /// key of a member who would be given the next one, or a member this
    /// device has learned is frozen or contested. One contested, then
    /// frozen, was left out already.
    fn calls_for_a_new_epoch(&self, now: &Reached) -> bool {
        let key = |(who, key): (&String, &String)| {
            !now.leaves_out(who) && self.keys.get(who).is_some_and(|was| was != key)
        };
        let out = now.frozen.iter().chain(&now.contested);
        now.keys.iter().any(key) || out.clone().any(|who| !self.leaves_out(who))
    }

    /// The members this device has learned are contested since, whom the
    /// epoch may still wrap (`spaces.md#a-contest`).
    fn newly_contested(&self, now: &Reached) -> Vec<String> {
        let new = now.contested.iter().filter(|who| !self.leaves_out(who));
        new.cloned().collect()
    }
}

/// A write that waits: it must start a new epoch, and a member that epoch
/// is to be wrapped for is one whose identity log, or encryption key, this
/// device does not hold yet ([`Holder::may_start_an_epoch`]). It is tried
/// again once their logs are here; the daemon fetches them from the
/// devices it is in touch with that hold the space
/// ([`Core::logs_wanted`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WaitsForLogs {
    /// The space.
    pub space: SpaceId,
    /// The members whose logs are not here.
    pub members: Vec<[u8; 32]>,
}

impl std::fmt::Display for WaitsForLogs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let n = self.members.len();
        write!(
            f,
            "this space needs a new key, and this device does not yet know {} of its \
             members well enough to give it to {}: it waits until it does",
            if n == 1 {
                "one".to_owned()
            } else {
                n.to_string()
            },
            if n == 1 { "them" } else { "them all" }
        )
    }
}

impl std::error::Error for WaitsForLogs {}

/// A `succeed` of this person's ([`Core::own_ends`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnEnd {
    pub entry: EntryId,
    /// The successor it names.
    pub to: SpaceId,
    /// Whom it says the successor leaves out.
    pub left_out: Vec<[u8; 32]>,
    /// Field 5, where it hands the space on (D334): the new owner, or
    /// `Some(None)` for none.
    pub new_owner: Option<Option<[u8; 32]>>,
    /// The space key that signed it, and the device it stands for.
    pub signer: KeyId,
    pub device: KeyId,
    pub time: Option<u64>,
}

/// A contest that calls for a new epoch in a space at once
/// (`spaces.md#a-contest`): the members this device learned are contested
/// since the current epoch reached it, and, where another device started
/// that epoch, that device, to be asked for their logs first: it may have
/// seen the contest end.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContestDue {
    /// The members newly known to be contested.
    pub who: Vec<[u8; 32]>,
    /// The device that started the current epoch, and its identity, where
    /// it is another device and has not been asked yet.
    pub ask: Option<(KeyId, [u8; 32])>,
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
    /// Whether they have a host of their own to name.
    pub hosted: bool,
    /// The contacts whose devices host them and keep a mailbox for them,
    /// which a yes by hand names too (D328): another way to have a host to
    /// name, though never named unasked outside a relationship.
    pub friends: Vec<[u8; 32]>,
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
    /// The addresses of their hosts, their own and their friends' that a
    /// yes names (D328): what is learned.
    pub what: Vec<String>,
}

impl Telling {
    /// Whether everyone else there has a host of the person's already:
    /// they are all contacts.
    fn among_contacts(&self) -> bool {
        self.who.is_empty()
    }

    /// Whether the person must be asked before software names their hosts
    /// there: they have a host, the space is no relationship, and they
    /// have given no answer, which is a list they set (D166). Among
    /// contacts too: whoever joins later reads every list ever set there.
    /// An offer always asks: whoever left emptied the list in leaving.
    /// Once they are in the space with a list set, empty or not, that is
    /// their answer, and only they change it.
    pub fn ask(&self) -> bool {
        self.has_hosts() && !self.relationship && (!self.joined || !self.set)
    }

    /// Whether a yes by hand has a host to name: one of their own, or a
    /// contact's device that keeps their mail (D328).
    pub fn has_hosts(&self) -> bool {
        self.hosted || !self.friends.is_empty()
    }

    /// Whether joining names the person's hosts: as they say now. No
    /// answer is a no (D166).
    pub fn joins_sharing(&self, reach: Option<bool>) -> bool {
        reach == Some(true)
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
    /// names (D75, `hosts.md#telling-others-where-to-reach-you`). Only in
    /// a relationship with a contact (D166), and never where the person's
    /// account says "no hosts here". Where the list was never set, the person is in the
    /// space, as whoever made it is, and this is their joining: every host
    /// of theirs that may be named unasked is. Where it is set, empty or
    /// not, a host names itself, and no device adds another: this device,
    /// where the list does not name it and the account does not say "not
    /// this host here" for it. A list emptied by mistake fills itself
    /// again that way.
    ///
    /// A device that named itself (D72) names itself unasked only in a
    /// relationship with a trusted contact.
    pub fn sets_unasked(&self) -> bool {
        if !self.relationship || !self.joined || !self.among_contacts() || self.said_no {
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
    // Added again after they left it, they are asked, and a node a device of
    // theirs wrote as it followed is no yes to that: one that was away
    // follows before it hears of the leave.
    let ever_left = sp.ever_left(me);
    account.is_some_and(|a| {
        account::spaces(a.state())
            .iter()
            .any(|r| r.space == *space && !r.declined && !(ever_left && r.succeeded.is_some()))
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

/// How long a space's review waits at most for the rest of the space to
/// arrive ([`Holder::arriving`]).
const ARRIVING_FOR: std::time::Duration = std::time::Duration::from_secs(60);

/// [`ARRIVING_FOR`], or `CARDINAL2_TEST_ARRIVING_MS` in tests.
fn arriving_for() -> std::time::Duration {
    std::env::var("CARDINAL2_TEST_ARRIVING_MS")
        .ok()
        .and_then(|v| v.parse().ok())
        .map_or(ARRIVING_FOR, std::time::Duration::from_millis)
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
    /// The authors of entries not taken since this was last asked, because
    /// their logs as held here do not list the keys the entries name
    /// (`spaces.md#authors`, D207): whose logs to get, after which the
    /// entries are taken when offered again.
    unlisted: Vec<[u8; 32]>,
    /// Those entries themselves, in memory only, at most
    /// [`UNCHECKED_BYTES`], the oldest let go first: tried again whenever
    /// the identity logs change, in case nobody offers them again (a
    /// deviation from D207's "not stored", which is kept for the disk, the
    /// set and serving: see DEVIATIONS.md).
    unchecked: std::collections::VecDeque<SealedEntry>,
    /// What failed a check here, not to be fetched again (D346).
    failed: Failed,
    /// The author of the space's genesis, while the space is not opened
    /// because their log as held here does not list its key (D216): opened
    /// once the logs give it.
    genesis_waits: Option<[u8; 32]>,
    /// When this device began holding it, in this run.
    since: std::time::Instant,
    /// Where it was first held in this run: when something new last came in
    /// it, until nothing had for a while ([`Holder::coming`], D338).
    first_came: Option<std::time::Instant>,
    file: AppendLog,
    /// Something was taken into the space in memory and could not be
    /// saved: what is in memory is no longer what the device holds, and
    /// is read again from what it does ([`Core::settle`]).
    unsaved: bool,
    /// Bumped whenever the state may have changed.
    pub version: u64,
    /// The encryption keys of the other members, for a new epoch.
    member_keys: Vec<HybridPublicKey>,
    /// The encryption keys, as a new epoch's entry names them, of the
    /// members who have not left and are given none of it: it says that its
    /// writer knew them all the same, and so not whom it leaves out (D354).
    left_out_keys: Vec<KeyMark>,
    /// The members a new epoch is to be wrapped for whose identity logs,
    /// or encryption keys, this device does not hold yet: while there are
    /// any it starts no epoch, since one started now would leave them out
    /// for want of their log, and nothing would tell anyone ([`WaitsForLogs`]).
    lacking: Vec<[u8; 32]>,
    /// The next write must start a new epoch because of who is in the
    /// space (`spaces.md#when-to-rotate`): by this device's record of the
    /// current epoch, or by the entries, or because the epoch was begun by
    /// a member this device would leave out.
    leave_out: bool,
    /// A contest that calls for a new epoch at once, by this device's
    /// record of the current one (`spaces.md#a-contest`).
    contest: Option<ContestDue>,
    /// The epochs whose writer this device has asked of a contest, or is
    /// asking now (`true`): in memory, so a restart asks again.
    asked: HashMap<String, bool>,
    /// By epoch id: what this device held when the epoch reached it.
    reached: BTreeMap<String, Reached>,
    reached_at: PathBuf,
    /// Whom this device has told its person of, among those added.
    arrivals: Arrivals,
    arrivals_at: PathBuf,
    /// That this device is locked out of an epoch here, and since when
    /// (`spaces.md#a-member-who-cannot-open-an-epoch`, D144).
    locked: Option<LockedOut>,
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
    /// which its person may send again here, and how many cannot be sent
    /// again here (D106): as last counted.
    pub(crate) uncarried: (usize, usize),
    /// The entries of this device's work in this space that the one that
    /// stands did not carry, where this is a successor that does not count:
    /// as last counted. What they name is live until they are sent again.
    pub(crate) fallen_work: Vec<EntryId>,
    /// The state of such a successor as it stood, with how many entries it
    /// was worked out from.
    pub(crate) stood: Option<(usize, Arc<cardinal_space::State>)>,
    /// Whom this person added in the space this one succeeds after its
    /// cut, whom this one does not hold (D295): as last counted.
    pub(crate) not_added: Vec<[u8; 32]>,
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
    /// Where the order entries became valid on this device is kept, in a
    /// space with a conversation (`profiles.md#relationship`, D53): each
    /// entry id in turn, appended as they come. Not synced to the disk on
    /// each append: what a crash loses of its end becomes valid again
    /// together, in log order, as on a first sync.
    shown_at: PathBuf,
    /// How `light.bin` and `initial-state.bin` are kept: they hold a state
    /// in the clear, with the secrets in it (`secrets.rs`, D147).
    secrets: crate::secrets::Secrets,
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

/// The most bytes of entries a holder keeps in memory, unstored, for want
/// of a listing of their keys ([`Holder::retry_unchecked`]).
const UNCHECKED_BYTES: usize = 1 << 20;

/// How many sealed ids of what failed a check are remembered for each space
/// (D346): 128 KiB of them.
const FAILED_IDS: usize = 4096;

/// The sealed ids of what failed a check in one space
/// (`spaces.md#entries-and-sealed-entries`, D346), the oldest forgotten
/// first. In memory: the log keeps the bytes of what was stored before it
/// was checked, and a start checks them again and remembers them so.
#[derive(Default)]
struct Failed {
    order: std::collections::VecDeque<[u8; 32]>,
    ids: std::collections::HashSet<[u8; 32]>,
}

impl Failed {
    fn note(&mut self, sid: [u8; 32]) {
        if !self.ids.insert(sid) {
            return;
        }
        self.order.push_back(sid);
        while self.order.len() > FAILED_IDS {
            if let Some(old) = self.order.pop_front() {
                self.ids.remove(&old);
            }
        }
    }
}

/// Of how many entries that came at once a notice may carry the entries:
/// of more it names the heads.
const PASS_ON_AT_MOST: usize = 16;

/// What ingesting objects did.
#[derive(Debug, Default)]
pub struct Ingested {
    /// Objects new to this device.
    pub new: usize,
    /// Some entries wait for parents this device lacks, or some that just
    /// came for the key they are sealed under.
    pub missing_parents: bool,
    /// How many objects, new or waiting until now, have all they need
    /// here: what this device can announce.
    pub complete: usize,
    /// Those of them it can pass on as they are. Fewer than `complete` when
    /// there were many, or some had been waiting: a notice then names the
    /// heads.
    pub objects: Vec<Vec<u8>>,
    /// Authors whose entries were not taken, because their logs as held
    /// here do not list the keys the entries name (D207), each with the
    /// label of their log and its heads as they were: once that log has
    /// more, the entries are asked for again.
    pub unlisted: Vec<([u8; 32], Vec<[u8; 32]>)>,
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
            unlisted: Vec::new(),
            unchecked: Default::default(),
            failed: Failed::default(),
            genesis_waits: None,
            since: std::time::Instant::now(),
            first_came: None,
            file,
            unsaved: false,
            version: 0,
            member_keys: Vec::new(),
            left_out_keys: Vec::new(),
            lacking: Vec::new(),
            leave_out: false,
            contest: None,
            asked: HashMap::new(),
            reached: BTreeMap::new(),
            reached_at: Self::dir(paths, &id).join("epochs.json"),
            arrivals: Arrivals::default(),
            arrivals_at: Self::dir(paths, &id).join("arrivals.json"),
            locked: None,
            kept_yes: None,
            kept_yes_at: Self::dir(paths, &id).join("kept-yes.json"),
            foreign: Vec::new(),
            foreign_ids: Default::default(),
            foreign_opened: HashMap::new(),
            follow_checked: None,
            uncarried: (0, 0),
            fallen_work: Vec::new(),
            stood: None,
            not_added: Vec::new(),
            initial_at: Self::dir(paths, &id).join("initial-state.bin"),
            notes: Notes::default(),
            notes_at: Self::dir(paths, &id).join("succession.json"),
            notes_gen: 0,
            notes_written: Arc::new(std::sync::Mutex::new(0)),
            carried: None,
            wants_initial: None,
            light_at: Self::dir(paths, &id).join("light.bin"),
            fetching: false,
            shown_at: Self::dir(paths, &id).join("shown.bin"),
            secrets: paths.secrets.clone(),
        };
        if let Ok(bytes) = std::fs::read(&h.notes_at) {
            h.notes = serde_json::from_slice(&bytes).unwrap_or_default();
        }
        h.kept_yes = std::fs::read(&h.kept_yes_at)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok());
        h.locked = std::fs::read(h.locked_out_path())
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
        let bytes = match self.secrets.read(&self.light_at) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
            Err(e) => {
                tracing::warn!("space {}: {e}", short(&self.id));
                return None;
            }
        };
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

    /// The order entries became valid on this device, as it was kept
    /// (D53). A torn id at the end is cut off, so that what is appended
    /// after it is read whole.
    fn shown_from_disk(&self) -> Vec<EntryId> {
        let Ok(bytes) = std::fs::read(&self.shown_at) else {
            return Vec::new();
        };
        let whole = bytes.len() - bytes.len() % 32;
        if whole != bytes.len() {
            let cut = std::fs::OpenOptions::new().write(true).open(&self.shown_at);
            if let Err(e) = cut.and_then(|f| f.set_len(whole as u64)) {
                tracing::warn!("space {}: the order shown: {e}", short(&self.id));
            }
        }
        bytes[..whole]
            .chunks_exact(32)
            .map(|c| c.try_into().expect("32"))
            .collect()
    }

    /// Appends to what is kept the entries that took a place in the order
    /// since (D53). Nothing is synced: this is paid on each change, and
    /// what a crash loses of it is not lost from the space.
    fn save_shown(&mut self) {
        let Some(sp) = self.space.as_mut() else {
            return;
        };
        let fresh = sp.take_shown();
        if fresh.is_empty() {
            return;
        }
        let bytes: Vec<u8> = fresh.concat();
        let written = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.shown_at)
            .and_then(|mut f| std::io::Write::write_all(&mut f, &bytes));
        if let Err(e) = written {
            tracing::warn!("space {}: keeping the order shown: {e}", short(&self.id));
        }
    }

    /// Starts again from nothing with `extra` added: opens the genesis, adds
    /// everything with no identity log at hand, so that nothing counts yet
    /// and no state is built, then judges it all once with the logs. The
    /// order entries became valid in here is kept (D53).
    fn rebuild(
        &mut self,
        extra: Vec<SealedEntry>,
        keys: &[&HybridKeyPair],
        logs: &[Arc<IdentityState>],
    ) {
        self.save_shown();
        let shown = match &self.space {
            Some(sp) => sp.shown_order(),
            None => self.shown_from_disk(),
        };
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
            self.check_held(&mut all, keys);
            self.pending = all;
            return;
        };
        // The genesis is checked against its author's listed key as any
        // entry is, once the author's log is held; until then the space is
        // not opened, and one that fails is not this space's genesis
        // (`spaces.md#authors`, D216).
        self.genesis_waits = None;
        if let Some(g) = space.entry(&self.id) {
            let author = g.author();
            let st = logs.iter().find(|s| s.identity == author);
            let sealed = space
                .sealed_entries()
                .find(|(id, _)| **id == self.id)
                .map(|(_, s)| s.clone());
            match space.judge().check_signature_against(g, st.map(|s| &**s)) {
                cardinal_space::validity::Signature::Holds => {}
                cardinal_space::validity::Signature::NotListed => {
                    tracing::debug!(
                        "space {}: not opened until {}'s log lists its genesis's key",
                        short(&self.id),
                        short(&author)
                    );
                    // its author's log is asked for, as for an entry not
                    // stored; what came is held as it is meanwhile
                    if !self.unlisted.contains(&author) {
                        self.unlisted.push(author);
                    }
                    self.genesis_waits = Some(author);
                    self.pending = all;
                    return;
                }
                cardinal_space::validity::Signature::Fails => {
                    tracing::info!(
                        "space {}: a genesis whose signature fails was dropped",
                        short(&self.id)
                    );
                    if let Some(g) = sealed {
                        let sid = g.sealed_id();
                        self.not_kept(sid);
                        all.retain(|s| s.sealed_id() != sid);
                    }
                    self.pending = all;
                    return;
                }
            }
        }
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
        space.keep_shown(&shown);
        let mut rest = all;
        loop {
            let mut progress = false;
            let mut still = Vec::new();
            for s in rest {
                match space.receive_against(s.clone(), keys, logs) {
                    Ok(_) => progress = true,
                    Err(cardinal_space::Error::NoEpochKey) => still.push(s),
                    Err(cardinal_space::Error::WrongSpace) => self.keep_foreign(s),
                    Err(cardinal_space::Error::KeyNotListed(author)) => self.not_stored(&s, author),
                    Err(e) => self.refused(&s, &e),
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
    ///
    /// The checkpoint gives its state blob (field 3), whose chunks are
    /// kept in `store`, so that another device of the person's can start
    /// from it ([`go_light_from`](Self::go_light_from)).
    pub fn go_light<S: cardinal_blob::ObjectStore>(
        &mut self,
        store: &S,
        identity: &Identity,
        keys: &Keys,
    ) -> anyhow::Result<Vec<Vec<u8>>> {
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
            let blob = |bytes: &[u8], epoch: &cardinal_space::EpochKey| {
                succession::state_blob(store, epoch, bytes)
                    .map(Some)
                    .map_err(|_| cardinal_space::Error::NotAllowed("the state blob was not kept"))
            };
            let (id, sealed, _) =
                sp.write_checkpoint_with(&identity.log, &keys.device.space, Some(now_ms()), blob)?;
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

    /// Makes this device a light holder of the space from `checkpoint`,
    /// written by another key of its person's, without working the state
    /// out itself (`state.md#light-holders`): `canonical` is what the
    /// checkpoint's state blob (field 3) holds, checked against its state
    /// root (field 2) by [`Space::go_light_from`].
    pub fn go_light_from(
        &mut self,
        identity: &Identity,
        checkpoint: &EntryId,
        canonical: &[u8],
    ) -> anyhow::Result<()> {
        let Some(sp) = self.space.as_mut() else {
            anyhow::bail!("the space is not open here yet");
        };
        if self.fetching {
            anyhow::bail!("the space is fetching its whole history first");
        }
        sp.go_light_from(&identity.id(), checkpoint, canonical)?;
        self.save_light()?;
        self.version += 1;
        Ok(())
    }

    /// The checkpoint this device would start from as a light holder
    /// rather than write one of its own, and its state blob: the latest
    /// valid one by its person (`state.md#light-holders`, "a checkpoint
    /// written by a key of its own identity") that gives a state root and
    /// a state blob, whose frontier is here, after which fewer than
    /// `within` entries are held, and that is not the one it is light
    /// from now.
    pub fn received_checkpoint(&self, me: &[u8; 32], within: usize) -> Option<(EntryId, Record)> {
        let sp = self.space.as_ref()?;
        if self.fetching || sp.ended() {
            return None;
        }
        let now = sp.light().and_then(|l| l.checkpoint);
        sp.checkpoints_by(me).into_iter().rev().find_map(|cp| {
            let (frontier, root) = sp.checkpoint_in(&cp)?;
            let blob = sp.checkpoint_blob(&cp)?;
            root?;
            if Some(cp) == now || frontier.iter().any(|f| sp.dag().get(f).is_none()) {
                return None;
            }
            let before = sp.dag().ancestors_of(&frontier).len();
            (sp.dag().len().saturating_sub(before) < within).then_some((cp, blob))
        })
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
        self.secrets.write(
            &self.light_at,
            &cardinal_crypto::Zeroizing::new(parts.encode()),
        )?;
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

    /// Where this space is held unjudged, its genesis among `all` naming
    /// a base or a space suite this software does not read: each other
    /// sealed entry is opened with the epoch key a wrap among them carries
    /// to this device, its nonce checked, and its inner kind and fields 7
    /// and 8 read against the sealed fields 1 and 4
    /// (`evolution.md#a-base-a-device-does-not-know`, D131). One that does
    /// not answer is malformed: it leaves `all` and the set, and is neither
    /// served nor counted as held. One whose key no wrap here gives yet
    /// waits, and is checked once one comes (D216). Nothing else of them
    /// is read: they wait with their genesis.
    fn check_held(&mut self, all: &mut Vec<SealedEntry>, keys: &[&HybridKeyPair]) {
        let ring = SealedEntry::wrapped_keys(all, keys);
        let held = all.iter().filter(|s| s.wraps().is_some()).any(|s| {
            s.held_genesis(&ring, keys)
                .is_some_and(|(id, _)| id == self.id)
        });
        if !held {
            return;
        }
        let mut bad = Vec::new();
        all.retain(|s| match s.read_held(&ring) {
            Ok(()) | Err(cardinal_space::Error::NoEpochKey) => true,
            Err(e) => {
                bad.push((s.sealed_id(), e));
                false
            }
        });
        for (sid, e) in bad {
            tracing::info!(
                "space {}: an entry of a space held unjudged is malformed and was dropped: {e}",
                short(&self.id)
            );
            self.not_kept(sid);
        }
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
        let bytes = self.secrets.read(&self.initial_at).ok()?;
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
        let mut came = std::collections::HashSet::new();
        for bytes in objects {
            let sid = *blake3::hash(bytes).as_bytes();
            let held = self.set.contains_id(&sid) || self.failed.ids.contains(&sid);
            if held || !came.insert(sid) {
                continue;
            }
            match SealedEntry::decode(bytes) {
                Ok(s) => {
                    fresh.push(s);
                    items.push((sid, bytes.clone()));
                }
                Err(e) => {
                    tracing::warn!("space {}: ignoring a bad object: {e}", short(&self.id));
                    self.failed.note(sid);
                }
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
        if self.space.is_none() {
            out.complete = fresh.len();
            self.rebuild(fresh, keys, logs);
        } else {
            let added = self.take_in(fresh, keys);
            out.complete = added.iter().sum();
            // of many, a notice names the heads
            if items.len() <= PASS_ON_AT_MOST {
                let added = items.into_iter().zip(&added).filter(|(_, n)| **n > 0);
                out.objects = added.map(|((_, bytes), _)| bytes).collect();
            }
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
        // One of these sealed under an epoch this device has no key for: the
        // entry that began it is too long to push, so what is written under
        // it can be the first to arrive, and the sender has both. Each such
        // entry asks once, so one that never opens here asks no more.
        let unopened = self.pending.iter().any(|s| came.contains(&s.sealed_id()));
        // fetching starts by reconciling with the sender again
        out.missing_parents = self.is_waiting() || unopened || started;
        Ok(out)
    }

    /// Takes entries into the open space, and tries again with them those
    /// no key could open yet. Returns how many entries each of `fresh`
    /// completed, itself included, and then each of those that waited.
    fn take_in(&mut self, fresh: Vec<SealedEntry>, keys: &[&HybridKeyPair]) -> Vec<usize> {
        let Some(space) = self.space.as_mut() else {
            return Vec::new();
        };
        let mut all = fresh;
        all.append(&mut self.pending);
        let mut added = Vec::with_capacity(all.len());
        for (s, r) in space.receive_together(all, keys) {
            added.push(match &r {
                Ok(Inserted::Added(released)) => released.len(),
                _ => 0,
            });
            self.became_of(s, r);
        }
        added
    }

    /// Puts a stored entry the open space was given where it now belongs.
    fn became_of(&mut self, s: SealedEntry, r: Result<Inserted, cardinal_space::Error>) {
        match r {
            Ok(_) => {}
            Err(cardinal_space::Error::NoEpochKey) => self.pending.push(s),
            Err(cardinal_space::Error::WrongSpace) => self.keep_foreign(s),
            Err(cardinal_space::Error::KeyNotListed(author)) => self.not_stored(&s, author),
            Err(e) => self.refused(&s, &e),
        }
    }

    /// Tries again the entries no key could open yet. Returns how many
    /// entries that completed.
    fn open_pending(&mut self, keys: &[&HybridKeyPair]) -> usize {
        self.take_in(Vec::new(), keys).iter().sum()
    }

    /// An entry whose signature cannot be checked yet, because its
    /// author's log as held here does not list the key it names, is not
    /// stored (`spaces.md#authors`, D207): it leaves the set, so that it
    /// is neither served nor counted as held, and reconciling brings it
    /// again once the author's log lists the key. Its bytes stay in the
    /// append-only file until that is written again, read and checked
    /// again at each start.
    fn not_stored(&mut self, s: &SealedEntry, author: [u8; 32]) {
        let sid = s.sealed_id();
        self.set.remove(&sid);
        self.locs.remove(&sid);
        if !self.unchecked.iter().any(|u| u.sealed_id() == sid) {
            self.unchecked.push_back(s.clone());
            let mut bytes: usize = self.unchecked.iter().map(|u| u.encode().len()).sum();
            while bytes > UNCHECKED_BYTES {
                let Some(old) = self.unchecked.pop_front() else {
                    break;
                };
                bytes -= old.encode().len();
            }
        }
        if !self.unlisted.contains(&author) {
            self.unlisted.push(author);
        }
        tracing::debug!(
            "space {}: an entry of {} waits to be offered again, once their log lists its key",
            short(&self.id),
            short(&author)
        );
    }

    /// A sealed entry the space did not take, for `why`. One that fails a
    /// check is dropped and not fetched again (D346).
    fn refused(&mut self, s: &SealedEntry, why: &cardinal_space::Error) {
        if why.is_final() {
            tracing::warn!("space {}: an entry was dropped: {why}", short(&self.id));
            self.not_kept(s.sealed_id());
        } else {
            tracing::debug!("space {}: entry not opened: {why}", short(&self.id));
        }
    }

    /// Drops what failed a check, by its sealed id, and remembers that id
    /// ([`Failed`]): it leaves the set, so it is neither served nor counted
    /// as held. Its bytes stay in the append-only file until that is written
    /// again, and are checked again at each start. The sealed id, never the
    /// entry's: a forged copy has the entry id of the real one.
    fn not_kept(&mut self, sid: [u8; 32]) {
        self.set.remove(&sid);
        self.locs.remove(&sid);
        self.failed.note(sid);
    }

    /// Tries again the entries not stored for want of a listing, now that
    /// the identity logs changed: those whose keys are listed now are taken
    /// and stored, and with them what no key could open until one of them
    /// brought it. Returns how many.
    fn retry_unchecked(&mut self, keys: &[&HybridKeyPair]) -> usize {
        if self.unchecked.is_empty() || self.space.is_none() {
            return 0;
        }
        let mut taken = Vec::new();
        let mut still = std::collections::VecDeque::new();
        let mut opened = 0;
        let mut all = Vec::from(std::mem::take(&mut self.unchecked));
        let unchecked = all.len();
        all.append(&mut self.pending);
        let space = self.space.as_mut().expect("checked");
        for (n, (s, r)) in space.receive_together(all, keys).into_iter().enumerate() {
            match r {
                Err(cardinal_space::Error::NoEpochKey) => self.pending.push(s),
                Ok(_) if n < unchecked => taken.push(s),
                Err(cardinal_space::Error::KeyNotListed(_)) if n < unchecked => still.push_back(s),
                Err(e) if n < unchecked => {
                    if e.is_final() {
                        self.failed.note(s.sealed_id());
                    }
                }
                // one that is stored, and was not opened before
                r => {
                    opened += 1;
                    self.became_of(s, r);
                }
            }
        }
        tracing::debug!(
            "space {}: {} entries taken late, {} still wait for a listing",
            short(&self.id),
            taken.len(),
            still.len()
        );
        // and those opened now, that wait for a listing too
        still.append(&mut self.unchecked);
        self.unchecked = still;
        let items: Vec<([u8; 32], Vec<u8>)> = taken
            .iter()
            .map(|s| {
                let b = s.encode();
                (*blake3::hash(&b).as_bytes(), b)
            })
            .collect();
        if let Err(e) = self.persist(&items) {
            tracing::warn!("space {}: keeping entries taken late: {e}", short(&self.id));
        }
        if taken.len() + opened > 0 {
            self.version += 1;
        }
        taken.len() + opened
    }

    /// The authors of entries not stored since this was last asked
    /// ([`not_stored`](Self::not_stored)).
    pub fn take_unlisted(&mut self) -> Vec<[u8; 32]> {
        std::mem::take(&mut self.unlisted)
    }

    /// Whether entries wait for parents this device lacks. A genesis is too
    /// long to push, so what follows it can be the first to arrive.
    fn is_waiting(&self) -> bool {
        match &self.space {
            Some(sp) => sp.dag().held().next().is_some(),
            None => self.set.len() > 0,
        }
    }

    /// Whether the space is still arriving here: some of what came waits
    /// for what it builds on, or for its author's log, and this device
    /// began holding it no longer than [`ARRIVING_FOR`] ago. What waits
    /// longer may never be complete, and holds nothing up.
    pub fn arriving(&self) -> bool {
        let waits = self.is_waiting() || !self.pending.is_empty() || !self.unchecked.is_empty();
        waits && self.since.elapsed() < arriving_for()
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
        // While this person's identity is frozen, their devices start no
        // new epoch (D154 amended): what they write waits anyway, and
        // nothing is sealed to them.
        let st = identity.log.state();
        if st.frozen {
            return false;
        }
        if self.leave_out {
            return true;
        }
        match (identity.enc.first(), &st.encryption_key) {
            (Some(k), Some(current)) if *k.public_key() == current.public => {
                !space.epoch_wrapped_for(k)
            }
            _ => false,
        }
    }

    /// Whether this device may start an epoch now: not while a member it
    /// would be wrapped for is one whose identity log, or encryption key,
    /// it does not hold. An epoch started then would leave them out for
    /// want of their log, by mistake, and for good: wraps name no one, the
    /// writer's later learning of them is a reason to rotate only on its
    /// next write, and nothing answers their notice by itself (D144). So it
    /// waits, and its write with it (`spaces.md#when-to-rotate`: the
    /// rotation comes in the same entry as or before the next write), while
    /// the logs are fetched from the devices the space came from.
    fn may_start_an_epoch(&self) -> anyhow::Result<()> {
        if self.lacking.is_empty() {
            return Ok(());
        }
        Err(WaitsForLogs {
            space: self.id,
            members: self.lacking.clone(),
        }
        .into())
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
        if rotate {
            self.may_start_an_epoch()?;
        }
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
            let (id, s, _) = space.rotate_knowing(
                &identity.log,
                &keys.device.space,
                &recipients,
                &self.left_out_keys,
                ops,
                Some(now_ms()),
            )?;
            // It has been started: what the same write holds besides goes
            // under it. Whether another is due is worked out again when
            // the write is done ([`Core::settle`]).
            self.leave_out = false;
            (id, s)
        } else {
            space.write_entry(&identity.log, &keys.device.space, ops, Some(now_ms()))?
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

    /// Writes `keep` ops ([`Space::write_keeps`]): on the `succeed` they
    /// keep, where one of them covers one
    /// (`spaces.md#a-succession-by-a-device-that-is-later-removed`), and
    /// else on the heads. Returns the sealed bytes.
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
        let end = end_kept(space, &ops);
        let (_, sealed) =
            space.write_keeps(&identity.log, &keys.device.space, ops, end.as_ref())?;
        let bytes = sealed.encode();
        self.persist(&[(sealed.sealed_id(), bytes.clone())])?;
        self.version += 1;
        Ok(bytes)
    }

    /// Writes an empty entry on `end`, a `succeed` another of the person's
    /// devices wrote: this one vouches for it ([`Space::write_vouching`]).
    /// Returns the sealed bytes.
    pub fn write_vouching(
        &mut self,
        identity: &Identity,
        keys: &Keys,
        end: &EntryId,
    ) -> anyhow::Result<Vec<u8>> {
        may_sign(identity, keys)?;
        let space = self
            .space
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("space not open yet"))?;
        let (_, sealed) =
            space.write_vouching(&identity.log, &keys.device.space, end, Some(now_ms()))?;
        let bytes = sealed.encode();
        self.persist(&[(sealed.sealed_id(), bytes.clone())])?;
        self.version += 1;
        Ok(bytes)
    }

    /// Adds members to a group in one entry, with the current key wrapped
    /// for them (`profiles.md#group`), refused where the next rotation
    /// would not fit ([`rotation_fits`]). Returns the sealed bytes.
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
        // Nobody is added only to be locked out: the next rotation wraps a
        // key for every member, and must fit in one sealed entry (D175, a
        // writer's rule, not validity).
        let after = everyone.len() + added.len();
        anyhow::ensure!(
            rotation_fits(after),
            "{} cannot take {}: the key for everyone in it would no longer fit in one entry",
            cardinal_space::group::name(space),
            if added.len() == 1 {
                "another member"
            } else {
                "that many more members"
            }
        );
        let sealed = if due {
            let mut all: Vec<SpaceOp> = added
                .iter()
                .map(|(who, _)| SpaceOp::add_member(*who, role))
                .collect();
            all.extend(ops);
            everyone.extend(added.iter().map(|(_, k)| k));
            let signing = &keys.device.space;
            let time = Some(now_ms());
            let left_out = &self.left_out_keys;
            space
                .rotate_knowing(&identity.log, signing, &everyone, left_out, all, time)?
                .1
        } else {
            space.add_members(
                &identity.log,
                &keys.device.space,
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
            &keys.device.space,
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

/// Adds `space` to those that took entries late, once.
fn note_late(late: &mut Vec<SpaceId>, space: SpaceId) {
    if !late.contains(&space) {
        late.push(space);
    }
}

/// Whether this device may sign for its person: it is in their log, and
/// that log is one this software can check (D112: a log naming a base it
/// does not know relies on no key, this device's included; nor one whose
/// base two `set_protocol`s left undecided, D152).
fn may_sign(identity: &Identity, keys: &Keys) -> anyhow::Result<()> {
    let st = identity.state();
    if st.unknown_base.is_some() {
        anyhow::bail!("This app can't check your identity: another of your devices moved it to a format this app doesn't read");
    }
    if st.base_undecided {
        anyhow::bail!(
            "This app can't check your identity: two of your devices named different formats \
             for it at once, and none of them has settled which"
        );
    }
    if st.power(&keys.key()).is_none() {
        anyhow::bail!("this device was removed");
    }
    Ok(())
}

/// The `succeed` the `keep`s of `ops` cover in `space`, by listing it or
/// what descends from it: the last one in log order, `None` where they
/// cover none.
fn end_kept(space: &Space, ops: &[SpaceOp]) -> Option<EntryId> {
    let dag = space.dag();
    let mut listed: Vec<&EntryId> = Vec::new();
    for o in ops {
        if let SpaceOpBody::Keep { entries, .. } = o.body() {
            listed.extend(entries);
        }
    }
    let ends = |x: &EntryId| {
        dag.get(x).is_some_and(|e| {
            let mut ops = e.ops().iter();
            ops.any(|o| matches!(o.body(), SpaceOpBody::Succeed { .. }))
        })
    };
    let mut order = dag.log_order().iter().rev();
    order
        .find(|x| ends(x) && listed.iter().any(|l| dag.is_ancestor_or_self(x, l)))
        .copied()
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
    /// Spaces in which entries came to count late, as the logs changed and
    /// not as anything arrived there, which the service has yet to act on
    /// ([`Core::take_late`]).
    late: Vec<SpaceId>,
    /// This is a recovery helper's: it holds what guardians' personas give
    /// it for the recovery (D80).
    pub takes_recovery_copies: bool,
    /// The spaces reconciled with a peer that holds them since this device
    /// started: a successor is posted again into only once it is.
    pub synced: std::collections::HashSet<SpaceId>,
    /// What the device's own file of names seen held, from before they
    /// were kept in the account, until it is kept there ([`names`], D164).
    legacy_seen: Option<BTreeMap<[u8; 32], Vec<SelfName>>>,
    /// For each space held, whom it showed when this device last kept
    /// them among the people seen ([`Core::note_people_in`]).
    seen_checked: HashMap<SpaceId, u64>,
    /// For each group the person is in, the valid entries it held when this
    /// device last looked: an entry not among them arrived since, and its
    /// author was seen ([`Core::note_people_in`]).
    entries_seen: HashMap<SpaceId, std::collections::HashSet<EntryId>>,
    /// Keeping the people seen is under way ([`Core::note_people_in`]):
    /// the writes it makes do not start it again.
    keeping_seen: bool,
    /// The people seen an old journal holds, worked out once for what it
    /// held then (D258, [`Core::old_seen`]).
    old_seen: std::sync::Mutex<Option<journal::OldSeenCache>>,
    /// The account's deletions ([`Core::deletions`], D369).
    deletions: deleted::Cache,
    /// For each identity this device has learned is frozen, in hex: the
    /// members, in hex, each space it held them in had when it learned
    /// of the freeze (D146, amended; [`Core::withheld`]). Kept on disk
    /// (`freezes.json`), as what was held then cannot be read again later.
    freezes: BTreeMap<String, BTreeMap<String, BTreeSet<String>>>,
}

/// Who a token session's device proof says asks
/// (`link.md#identity-binding`): an identity, the signing key of the
/// device it names, and the session's static key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Asker {
    /// The identity the proof names.
    pub identity: [u8; 32],
    /// The device's signing key.
    pub key: [u8; 32],
    /// The session's static X25519 key.
    pub link: [u8; 32],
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
    /// This person made it with a key their recovery by guardians removed,
    /// and nothing keeps its genesis yet: this side keeps it at once, and
    /// it counts again for both (`contact.md#reaching-a-contact-again`,
    /// D253, D269).
    pub carried: bool,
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

/// Whether `device` is one the person of `log` came back on: a device in
/// effect that a root key added after the log began, by the new root of a
/// recovery through guardians (D253) or by their recovery words (D341).
/// The root key is the person, so what it adds is their device.
fn came_back(log: &IdentityLog, device: &KeyId) -> bool {
    let st = log.state();
    let Some(added) = st.keys.get(device).and_then(|k| log.get(&k.added_in)) else {
        return false;
    };
    let recovered = log.recoveries().into_iter();
    let mut recovered = recovered.filter(|r| st.in_effect.contains(&r.entry));
    let by = added.signer();
    !added.is_genesis()
        && by != *device
        && (st.roots.contains_key(&by) || recovered.any(|r| r.root == by))
}

/// Whether the person of `log` came back at some time: by a recovery in
/// effect, or on a device [`came_back`] tells of.
fn has_come_back(log: &IdentityLog) -> bool {
    let st = log.state();
    let recoveries = log.recoveries();
    recoveries.iter().any(|r| st.in_effect.contains(&r.entry))
        || st.keys.keys().any(|k| came_back(log, k))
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
            late: Vec::new(),
            takes_recovery_copies: false,
            synced: Default::default(),
            legacy_seen: Self::load_legacy_seen(paths),
            seen_checked: HashMap::new(),
            entries_seen: HashMap::new(),
            keeping_seen: false,
            old_seen: Default::default(),
            deletions: Default::default(),
            freezes: Self::load_freezes(paths),
        };
        if paths.identity_log().exists() {
            let (file, records) = AppendLog::open(&paths.identity_log())?;
            core.identity = Some(Self::build_identity(file, records, &core.keys)?);
        }
        if core.identity.is_some() {
            core.load_others()?;
            core.read_logs();
            core.open_held()?;
        }
        Ok(core)
    }

    /// Opens every space held in the store, and judges them.
    fn open_held(&mut self) -> anyhow::Result<()> {
        if let Ok(rd) = std::fs::read_dir(self.paths.spaces()) {
            for d in rd.flatten() {
                let name = d.file_name().to_string_lossy().into_owned();
                let Ok(b) = hex::decode(&name) else { continue };
                let Ok(id) = <[u8; 32]>::try_from(&b[..]) else {
                    continue;
                };
                self.open_space(id)?;
            }
        }
        self.settle_all();
        self.note_people_everywhere();
        Ok(())
    }

    fn load_others(&mut self) -> anyhow::Result<()> {
        let Ok(rd) = std::fs::read_dir(self.paths.others()) else {
            return Ok(());
        };
        for d in rd.flatten() {
            let (file, records) = AppendLog::open(&d.path())?;
            let mut entries = Vec::new();
            let mut locs = HashMap::new();
            for (loc, b) in records {
                // what a log held unjudged kept, as it was taken (D118)
                let e =
                    IdentityEntry::decode(&b).or_else(|_| IdentityEntry::decode_unjudged(&b))?;
                locs.insert(e.id(), loc);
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
            // offered once its parents are here, as in [`Core::build_identity`]
            let mut set = MemSet::new();
            for id in locs.keys() {
                if log.get(id).is_some() || log.has_attached(id) {
                    set.insert(*id);
                }
            }
            let other = OtherLog {
                log,
                file,
                locs,
                set,
            };
            self.others.entry(other.log.id()).or_insert(other);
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
            // held, not kept, and only so much of it, the oldest let go
            // first, as an entry waiting for its parents is
            let mut bytes: usize = arriving.iter().map(Vec::len).sum();
            let most = cardinal_identity::log::MAX_WAITING_BYTES;
            let over = arriving
                .iter()
                .take_while(|b| {
                    let go = bytes > most;
                    if go {
                        bytes -= b.len();
                    }
                    go
                })
                .count();
            arriving.drain(..over);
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
            .chain(self.own_personas())
            .filter(|id| Some(*id) != me)
            .find(|id| identity_log_label(id) == *label)
    }

    /// The personas this person holds that are not burned, by identity:
    /// their logs are carried between this person's own devices, so that
    /// each device that acts as one holds what the others wrote
    /// (`identity.md#personas`, `personas.rs`).
    pub fn own_personas(&self) -> Vec<[u8; 32]> {
        self.account()
            .and_then(|a| a.space.as_ref())
            .map(|s| {
                cardinal_space::account::personas(s.state())
                    .into_iter()
                    .filter(|p| !p.burned)
                    .map(|p| p.identity)
                    .collect()
            })
            .unwrap_or_default()
    }

    /// This person's contacts, from the account space.
    pub fn contacts(&self) -> Vec<cardinal_space::account::ContactRecord> {
        self.account()
            .and_then(|a| a.space.as_ref())
            .map(|s| cardinal_space::account::contacts(s.state()))
            .unwrap_or_default()
    }

    /// When `contact` connected: when their record was written, by the
    /// clock of this person's device that wrote it, never later than now
    /// by this one's. The account keeps it, through a succession of its
    /// own too, so it is the same on each device and after a restart, an
    /// update or a recovery.
    pub fn contact_since(&self, contact: &cardinal_space::account::ContactRecord) -> Option<u64> {
        let account = self.account()?.space.as_ref()?;
        let at = account.state().node(&contact.node)?.created?;
        Some(at.min(now_ms()))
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
            let mut members = space.present();
            members.extend(self.waits_for_keep(id));
            let members = members.into_iter();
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

    /// The person's own devices that say they help others now, and so relay
    /// (`hosts.md#devices-that-help`).
    pub fn devices_that_help(&self) -> std::collections::HashSet<KeyId> {
        let space = self.account().and_then(|a| a.space.as_ref());
        let devices = space.map(|s| cardinal_space::account::devices(s.state()));
        let helping = devices.into_iter().flatten().filter(|d| d.always_on);
        helping.map(|d| d.key).collect()
    }

    /// This person's own devices that are their host
    /// (`hosts.md#a-persons-own-host`, D107), each as the grant its device
    /// node stands for: field 4 says it is a host, field 5 that it keeps a
    /// mailbox, field 6 where it is reached, its link key is the identity
    /// log's, and it serves with storage too where the account says it is
    /// a restore point (a host by the person's act, not one that named
    /// itself). A grant to itself is no grant (D107), and says nothing here.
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
        // and the devices of contacts that keep their mail, which a yes by
        // hand names too (D328)
        let keeping = crate::hosting::keeping_mail_in(self);
        let mut friends: Vec<[u8; 32]> = Vec::new();
        for h in &keeping {
            if !friends.contains(&h.who) {
                friends.push(h.who);
            }
        }
        let endpoints = hosts
            .iter()
            .flat_map(|(g, _)| g.endpoints.iter())
            .chain(keeping.iter().flat_map(|h| h.grant.endpoints.iter()));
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
            friends,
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
    /// devices know it: those a read position in their journal comes
    /// after, or every one where a position names none
    /// (`profiles.md#read-positions`, D237). Where the journal holds no
    /// position for the space, as after a recovery that found none, those
    /// their own read marker there comes after (D238). Otherwise a marker
    /// of theirs is never read back: it is a courtesy to the others.
    pub fn read_here(&self, space: &SpaceId, messages: &[relationship::Message]) -> Vec<bool> {
        let (Some(me), Some(sp)) = (
            self.me(),
            self.spaces.get(space).and_then(|h| h.space.as_ref()),
        ) else {
            return vec![false; messages.len()];
        };
        let at = self.read_positions(space);
        if at.is_empty() {
            return relationship::read_by(sp, &me, messages);
        }
        let mut read = vec![false; messages.len()];
        let dag = sp.dag();
        for pos in at {
            let Some(pos) = pos else {
                return vec![true; messages.len()];
            };
            // the message it names, shown or not: a deleted one's entry
            // still says what came before it
            let upto = messages.iter().find(|m| m.id == pos).map(|m| m.entry);
            let Some(upto) = upto.or_else(|| sp.state().node(&pos).map(|n| n.created_in)) else {
                continue;
            };
            // of a message a successor carried, the entry is not here
            let before = dag.past(&[upto]);
            for (m, r) in messages.iter().zip(read.iter_mut()) {
                *r |= m.entry == upto || before.contains(&m.entry);
            }
        }
        read
    }

    /// Whether the journal holds a read position for `space`: where it does
    /// not, the person's own marker there stands in for one (D238).
    pub fn has_read_position(&self, space: &SpaceId) -> bool {
        !self.read_positions(space).is_empty()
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
    /// Nor is one they are in while it is deleted (D369): this is what
    /// hides it from every window and program.
    pub fn is_joined(&self, space: &SpaceId) -> bool {
        self.accepted(space) && !self.is_deleted(space)
    }

    /// What this person's account records of a no to naming their hosts
    /// in a space (D75).
    /// What is recorded for a space it succeeds holds for it
    /// (`profiles.md#account`, "A successor takes its place").
    /// Whether this person's software, as an admin or owner of `group`,
    /// makes the introductions its members ask for without asking them
    /// (D167): the account's field 7 for it, true if absent.
    pub fn introduces_unasked(&self, group: &SpaceId) -> bool {
        match self.account().and_then(|h| h.space.as_ref()) {
            Some(acc) => account::introduces_unasked_in(acc.state(), &self.chain(group)),
            None => true,
        }
    }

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
        // While this person's identity is contested or frozen, what this
        // device writes is held (D146) and changes nothing here, so the
        // same entry would be due again on every round.
        if self.untrusted(&me).is_some() {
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
        // A device that named itself (D72) names itself unasked only in a
        // relationship with a trusted contact (D166). There it takes itself
        // out at once when that contact stops being trusted, and gives no
        // new address or token (D163, D170). Anywhere else it was named by
        // the person's yes, and is kept current as any host is.
        let self_named = self
            .mailboxes()
            .iter()
            .any(|(g, device)| *device == self.keys.key() && crate::outside::is_self_named(g));
        let relationship = open.is_some_and(|s| s.profile() == Profile::RELATIONSHIP);
        if host && self_named && relationship && !self.among_trusted(space) {
            reach.retain(|r| r.host != here);
            return Some(reach);
        }
        if host {
            let mut kept = reach.clone();
            let changed = crate::mailbox::kept_current(&mut kept, &here, endpoints, active, fresh);
            if !changed {
                return None;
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
    /// someone out of, and that their list there still names: to be
    /// replaced there. One written there again, with a list that changed
    /// elsewhere, is no other token for it.
    pub(crate) fn carried_tokens_to_replace(
        &self,
        space: &SpaceId,
        me: &[u8; 32],
    ) -> Vec<[u8; 16]> {
        let Some(sp) = self.spaces.get(space).and_then(|h| h.space.as_ref()) else {
            return Vec::new();
        };
        let Some(old) = sp.succeeds() else {
            return Vec::new();
        };
        let was = self.spaces.get(&old).and_then(|h| h.space.as_ref());
        if !was.is_some_and(|was| crate::allowing::left_out(was, sp)) {
            return Vec::new();
        }
        let carried = crate::allowing::carried(sp, me).unwrap_or_default();
        let named = cardinal_space::relationship::reach_of(sp, me).into_iter();
        let named = named.map(|r| r.token);
        named.filter(|t| carried.contains(t)).collect()
    }

    /// Whether the log of `who`, as held here, has a device with this link
    /// key.
    pub fn is_device_of(&self, who: &[u8; 32], link: &[u8; 32]) -> bool {
        let log = self.others.get(who).map(|o| o.log.state());
        log.is_some_and(|log| {
            let mut links = log.keys.values().filter_map(|k| k.link_key.as_ref());
            links.any(|l| l.x25519() == link)
        })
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
            let by_this_device = |e: &EntryId| sp.entry(e).is_some_and(|e| sp.device_of(e) == here);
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

    /// The space a member's reach node gave out `token` in, in the list as
    /// it stands or in any they ever set there, as what stands in its place
    /// here: what a session this device opened with that token is for
    /// (round 1220d, [`crate::members`]).
    pub fn space_of_members_token(&self, token: &[u8; 16], member: &[u8; 32]) -> Option<SpaceId> {
        let open = self.spaces.iter();
        let mut open = open.filter_map(|(id, h)| Some((id, h.space.as_ref()?)));
        let given = open.find(|(_, sp)| {
            let ever = cardinal_space::relationship::reach_ever(sp, member);
            ever.iter().any(|r| r.token == *token)
        });
        given.map(|(id, _)| self.current(id))
    }

    /// The space a session opened with `token` links this device and
    /// `asker`'s, two members of it, for: where the token was given out,
    /// by this person or by the asker's, and what stands in its place,
    /// while the asker is a current member there ([`Core::token_member`])
    /// and this person has joined it. Such a session carries that space
    /// both ways, as one with a member connected to both does, and nothing
    /// else (`hosts.md#delivery-tokens`: a session reached with a token
    /// names that space alone, and its successors).
    pub fn member_link(&self, token: &[u8; 16], asker: &Asker) -> Option<SpaceId> {
        let space = self
            .space_of_token(token)
            .or_else(|| self.space_of_members_token(token, &asker.identity))?;
        let me = self.me()?;
        let current = self.spaces.get(&space).and_then(|h| h.space.as_ref())?;
        let refused = self
            .contacts()
            .iter()
            .any(|c| c.identity == asker.identity && c.refused);
        let ok = asker.identity != me
            && !refused
            && self.token_member(&space, Some(asker))
            && self.links_for(&space)
            && !current.has_left(&me)
            && !current.ended();
        ok.then_some(space)
    }

    /// A device of a member who is not this person's contact, asking a host
    /// of this person's for a relay with `token` (D327,
    /// `hosts.md#rendezvous`): its identity, signing key and link key, by
    /// the static key `who` the host saw. Only where this person gave
    /// `token` out for `host` in a space, as it stands or ever there, and
    /// the device would be linked for what stands in its place now, as
    /// [`Core::member_link`] judges a session with it. Their own devices,
    /// contacts of any kind and anyone else get `None`.
    pub fn relayed_member(
        &self,
        token: &[u8; 16],
        host: &[u8; 32],
        who: &[u8; 32],
    ) -> Option<([u8; 32], KeyId, HybridPublicKey)> {
        let me = self.me()?;
        let gave = |id: &SpaceId, sp: &Space| {
            let now = self.reach_of(id, &me).into_iter();
            let ever = relationship::reach_ever(sp, &me).into_iter();
            now.chain(ever)
                .any(|r| r.token == *token && r.host == *host)
        };
        let open = self.spaces.iter();
        let mut open = open.filter_map(|(id, h)| Some((id, h.space.as_ref()?)));
        let (given, _) = open.find(|(id, sp)| gave(id, sp))?;
        let space = self.current(given);
        let sp = self.spaces.get(&space).and_then(|h| h.space.as_ref())?;
        let contacts = self.contacts();
        for m in sp.members() {
            let identity = m.identity;
            if identity == me || contacts.iter().any(|c| c.identity == identity) {
                continue;
            }
            let Some(other) = self.others.get(&identity) else {
                continue;
            };
            let st = other.log.state();
            if st.frozen {
                continue;
            }
            let found = st.keys.values().find_map(|k| {
                let link = k.link_key.clone()?;
                (link.x25519() == who).then_some((k.key, link))
            });
            let Some((key, link)) = found else { continue };
            let asker = Asker {
                identity,
                key,
                link: *who,
            };
            return (self.member_link(token, &asker) == Some(space))
                .then_some((identity, key, link));
        }
        None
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

    /// Whether a token session whose device proof names `asker` may fetch
    /// the space a token was given in, `given`, and what stands in its
    /// place (D150, `hosts.md#storage`): a token is a ticket to be heard,
    /// and names no one, so this device, the owner's own, serves those
    /// spaces only to a device of a member it holds as current in the one
    /// that stands here now. Not one a succession took out, not one who
    /// left, not one it knows to be frozen or contested, nor one a frozen
    /// member added whom it would wrap for no one ([`Core::withheld`]).
    /// Asked again for each request, against the space as it is then.
    /// Without a device proof, or with one whose keys are not a device of
    /// the identity it names, nothing but the owner's log is served.
    pub fn token_member(&self, given: &SpaceId, asker: Option<&Asker>) -> bool {
        let Some(a) = asker else {
            return false;
        };
        let space = self.current(given);
        let Some(sp) = self.spaces.get(&space).and_then(|h| h.space.as_ref()) else {
            return false;
        };
        let device = if self.me() == Some(a.identity) {
            self.is_own_device(&a.link) == Some(a.key)
        } else {
            self.has_device(&a.identity, &a.key, &a.link)
        };
        device
            && self.shares(&a.identity, &space)
            && !sp.has_left(&a.identity)
            && self.untrusted(&a.identity).is_none()
            && !self.withheld(&space).contains(&a.identity)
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
        self.sealed_of(space, self.entry_ids_by(space, device))
    }

    /// The ids of those [`entries_by`](Self::entries_by) gives, in the same
    /// order, without encoding any.
    pub fn entry_ids_by(&self, space: &SpaceId, device: &KeyId) -> Vec<EntryId> {
        let Some(h) = self.spaces.get(space).and_then(|h| h.space.as_ref()) else {
            return Vec::new();
        };
        let mut out: Vec<(Option<usize>, EntryId)> = h
            .sealed_entries()
            .filter(|(id, _)| h.entry(id).is_some_and(|e| h.device_of(e) == *device))
            .map(|(id, _)| (h.dag().position(id), *id))
            .collect();
        out.sort_by_key(|(at, _)| *at);
        out.into_iter().map(|(_, id)| id).collect()
    }

    /// Those of `ids` that this device holds of a space, sealed.
    pub fn sealed_of(&self, space: &SpaceId, ids: Vec<EntryId>) -> Vec<(EntryId, Vec<u8>)> {
        let Some(h) = self.spaces.get(space).and_then(|h| h.space.as_ref()) else {
            return Vec::new();
        };
        let sealed = |id: EntryId| Some((id, h.sealed(&id)?.encode()));
        ids.into_iter().filter_map(sealed).collect()
    }

    /// The encoded length of the signature records of the sealed entry
    /// `sealed` of `space`, opened with the space's keys; `None` where it
    /// does not open here.
    pub fn sealed_signature_bytes(&self, space: &SpaceId, sealed: &[u8]) -> Option<usize> {
        let sp = self.spaces.get(space).and_then(|h| h.space.as_ref())?;
        let sealed = cardinal_space::SealedEntry::decode(sealed).ok()?;
        let (e, _) = sealed.open(sp.keyring(), &[]).ok()?;
        Some(
            e.signed()
                .signatures()
                .iter()
                .map(|s| s.to_record().encode().len())
                .sum(),
        )
    }

    /// The length of the encoded signature records of entry `id` of
    /// `space`, as an envelope's padding reckons it (`hosts.md#envelopes`,
    /// D189); 0 where it is not held.
    pub fn signature_bytes(&self, space: &SpaceId, id: &EntryId) -> usize {
        let Some(e) = self
            .spaces
            .get(space)
            .and_then(|h| h.space.as_ref())
            .and_then(|s| s.entry(id))
        else {
            return 0;
        };
        e.signed()
            .signatures()
            .iter()
            .map(|s| s.to_record().encode().len())
            .sum()
    }

    /// Whether the device this person met contact `c` through was removed
    /// from their identity (D178, D199, `contact.md#accepting`): the key
    /// that signed their first entry in the relationship the record names
    /// is in effect no more, as their log held here says, whoever it came
    /// from, and that entry no longer counts, witnessed or kept by nobody.
    /// A device the contact retired, whose work their other devices
    /// witnessed or kept, is not marked. A new invitation's relationship,
    /// once the record names it, has a first entry of its own.
    pub fn met_device_removed(&self, c: &cardinal_space::account::ContactRecord) -> bool {
        let Some(sp) = self.spaces.get(&c.space).and_then(|h| h.space.as_ref()) else {
            return false;
        };
        let Some(other) = self.others.get(&c.identity) else {
            return false;
        };
        let first = sp.dag().log_order().iter().find_map(|id| {
            sp.entry(id)
                .filter(|e| e.author() == c.identity)
                .map(|e| (*id, sp.device_of(e)))
        });
        let Some((id, key)) = first else {
            return false;
        };
        let st = other.log.state();
        let gone = !st.keys.contains_key(&key) && !st.roots.contains_key(&key);
        gone && !sp.validity().is_valid(&id)
    }

    /// The space key of space suite 1 of `device`, a key of `identity`, by
    /// its log as held here (this person's own, or another's).
    pub fn space_key_of(&self, identity: &[u8; 32], device: &KeyId) -> Option<[u8; 32]> {
        let st = match self.identity.as_ref() {
            Some(i) if i.id() == *identity => i.log.state(),
            _ => self.others.get(identity)?.log.state(),
        };
        let suite = cardinal_identity::suites::space_suite_1();
        st.space_key_of(device, &suite)?.try_into().ok()
    }

    /// Whether the relationship `space` still counts: its genesis is
    /// valid here. One made by a device since removed, whose work nobody
    /// kept, does not (`contact.md#reaching-a-contact-again`, D203 #5). A
    /// space not held here is not judged, and counts.
    pub fn relationship_counts(&self, space: &SpaceId) -> bool {
        match self.spaces.get(space).and_then(|h| h.space.as_ref()) {
            Some(sp) => sp.validity().is_valid(space),
            None => true,
        }
    }

    /// D263 (`profiles.md#account`, contact field 13): on a recovery
    /// helper, each contact recorded for `anyone` (32 zero bytes), whose
    /// guardian's proposal in the relationship names `who`, gets `who` in
    /// field 13, as the guardian's persona recorded it from the start.
    /// Returns the `set` ops to write in the account.
    pub fn recovery_named(&self, who: &[u8; 32], anyone: &[u8; 32]) -> Vec<SpaceOp> {
        self.contacts()
            .into_iter()
            .filter(|c| c.recovery_of.as_ref() == Some(anyone))
            .filter(|c| {
                let sp = self.spaces.get(&c.space).and_then(|s| s.space.as_ref());
                sp.is_some_and(|sp| {
                    relationship::proposals(sp)
                        .iter()
                        .any(|p| p.author == c.identity && p.identity == *who)
                })
            })
            .map(|c| account::set_field(c.node, account::RECOVERY_OF, who.to_vec()))
            .collect()
    }

    /// Whether this person came back, on this device or another of theirs
    /// ([`came_back`]).
    pub fn came_back_here(&self) -> bool {
        let ident = self.identity.as_ref();
        ident.is_some_and(|i| has_come_back(&i.log))
    }

    /// D253 (`contact.md#reaching-a-contact-again`): whether the
    /// relationship `space` with `who` no longer counts only because they
    /// came back, by guardians or by their words (D341), and their key that
    /// made its genesis was removed. Such
    /// a relationship is carried when the two reach each other again, not
    /// replaced: its genesis is sent, the recovered side keeps it at once,
    /// and it counts again for both (D269).
    pub fn carried_after_their_recovery(&self, who: &[u8; 32], space: &SpaceId) -> bool {
        let Some(sp) = self.spaces.get(space).and_then(|h| h.space.as_ref()) else {
            return false;
        };
        if sp.validity().is_valid(space) || !self.started_before_recovery(who, space) {
            return false;
        }
        let other = self.others.get(who);
        other.is_some_and(|o| has_come_back(&o.log))
    }

    /// The spaces where this device waits to start an epoch for want of
    /// members' identity logs ([`WaitsForLogs`]), each with those members.
    pub fn logs_wanted(&self) -> Vec<(SpaceId, Vec<[u8; 32]>)> {
        self.spaces
            .iter()
            .filter(|(_, h)| !h.lacking.is_empty())
            .map(|(id, h)| (*id, h.lacking.clone()))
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
            || self.waits_for_keep(label).contains(identity)
    }

    /// Where `label` is a successor open here that the space it succeeds
    /// leads to, whose genesis does not count here yet, those its genesis
    /// names: its owner's review kept the change a lost device of theirs
    /// made, and the `keep` of the genesis is written in the successor
    /// (`spaces.md#a-succession-by-a-device-that-is-later-removed`, D334).
    /// Nobody is in it until that `keep` is here, and it can come only from
    /// those who will be. Where `label` succeeds nothing and fell with a
    /// device its owner lost, those who were in it, until the `keep` their
    /// devices write at once is here (D338, [`Core::fallen_with`]). Empty
    /// for any other space.
    pub fn waits_for_keep(&self, label: &[u8; 32]) -> Vec<[u8; 32]> {
        let open = |id: &[u8; 32]| self.spaces.get(id).and_then(|h| h.space.as_ref());
        let Some(sp) = open(label).filter(|sp| sp.validity().unwitnessed.contains(label)) else {
            return Vec::new();
        };
        let old = sp.succeeds();
        if old.is_none() {
            return self.fallen_with(sp);
        }
        if old.and_then(|o| open(&o)).and_then(|o| o.successor()) != Some(*label) {
            return Vec::new();
        }
        let named = cardinal_space::succession::genesis_members(sp);
        named.into_iter().map(|(who, _)| who).collect()
    }

    /// Who was in `sp`, a space another person started whose genesis counts
    /// no more, the device that wrote it having been lost: those its genesis
    /// names, and those its admins added since, as its entries say. One of
    /// them has the `keep` that makes it stand again, or will (D338), and
    /// what they send of it must be taken meanwhile. Nobody, once its
    /// owner's review left the genesis out.
    fn fallen_with(&self, sp: &Space) -> Vec<[u8; 32]> {
        let genesis = sp.dag().get(&sp.id());
        let Some(g) = genesis.filter(|g| Some(g.author()) != self.me()) else {
            return Vec::new();
        };
        if sp.left_out_by(&g.author()).contains(&sp.id()) {
            return Vec::new();
        }
        let mut roles: BTreeMap<[u8; 32], u64> = BTreeMap::new();
        for x in sp.dag().log_order() {
            let Some(e) = sp.dag().get(x) else { continue };
            let by = roles.get(&e.author()).copied().unwrap_or(0);
            if *x != sp.id() && by < cardinal_space::entry::ADMIN {
                continue;
            }
            for o in e.ops() {
                if let SpaceOpBody::AddMember { identity, role, .. } = o.body() {
                    let r = roles.entry(*identity).or_insert(*role);
                    *r = (*r).max(*role);
                }
            }
        }
        roles.into_keys().filter(|m| !sp.has_left(m)).collect()
    }

    /// Whether this device links with other members for `space`: its person
    /// has joined it, or it waits for the `keep` of its genesis
    /// ([`Core::waits_for_keep`]).
    pub fn links_for(&self, space: &SpaceId) -> bool {
        self.is_joined(space)
            || self
                .me()
                .is_some_and(|me| self.waits_for_keep(space).contains(&me))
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
    /// theirs, signed by a key the recovery removed, set aside, and a
    /// successor's only where the `succeed` that names it is kept already
    /// (`hosts.md#restore`, D80, D81, D334). Their keeps can then reach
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
    /// it: its genesis theirs, set aside, and a successor's only once they
    /// kept the succession.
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
        // a successor, only where a `succeed` of theirs that counts here
        // names it, which their review kept: the genesis is kept with it
        // (D334)
        let named = |old: SpaceId| {
            let o = self.spaces.get(&old).and_then(|h| h.space.as_ref());
            o.is_some_and(|o| {
                o.succeeds_naming(label)
                    .iter()
                    .filter_map(|x| o.dag().get(x))
                    .any(|e| e.author() == *identity)
            })
        };
        sp.succeeds().is_none_or(named)
            && g.author() == *identity
            && sp.validity().unwitnessed.contains(label)
            && st.removed().any(|k| *k == sp.device_of(g))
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
            || !ident.state().is_removed(&sp.device_of(g))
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

    /// A space this person started with a device since lost, which their
    /// account does not list, and a contact offers them again (D341): who
    /// offers it, and the name they give it. Nothing of it counts until the
    /// person says yes, and [`Core::take_up_own`] keeps its genesis. `None`
    /// for one that stands, that was handed on, that this person left or
    /// said no to, or while the account is not open.
    pub fn own_offered_back(&self, space: &SpaceId) -> Option<cardinal_space::group::Offer> {
        let me = self.me()?;
        let ident = self.identity.as_ref()?;
        let sp = self.spaces.get(space)?.space.as_ref()?;
        let g = sp.dag().get(space)?;
        let fell = g.author() == me
            && sp.succeeds().is_none()
            && sp.validity().unwitnessed.contains(space)
            && ident.state().is_removed(&sp.device_of(g));
        if !fell || sp.has_left(&me) {
            return None;
        }
        self.account()?.space.as_ref()?;
        if self.listed_in_account().contains(space) {
            return None;
        }
        let contacts = self.contacts().into_iter().filter(|c| !c.refused);
        contacts
            .flat_map(|c| self.offers_from(&c.identity))
            .find(|o| o.space == *space)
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
                let wanted = || !out.contains(&o.space) && !self.refuses(&o.space);
                if Some(o.from) == me && !open(&o.space) && wanted() {
                    out.push(o.space);
                }
            }
        }
        out
    }

    /// What this device knows that stands against trusting `who`'s keys:
    /// whether their identity is frozen, or contested
    /// (`identity.md#contested-identities`, `#frozen-identities`). `None`
    /// for an identity whose log it does not hold, or holds unjudged.
    pub fn untrusted(&self, who: &[u8; 32]) -> Option<Untrusted> {
        let st = self.logs.iter().find(|st| st.identity == *who)?;
        if st.frozen {
            Some(Untrusted::Frozen)
        } else if st.contested {
            Some(Untrusted::Contested)
        } else {
            None
        }
    }

    /// What this person is told while their own identity is contested or
    /// frozen, as this device knows it: what they write and offer waits
    /// (`identity.md#contested-identities`, D146). Their entries past the
    /// cut are held on every device, their own included. `None` otherwise.
    pub fn writes_wait(&self) -> Option<String> {
        let me = self.me()?;
        self.untrusted(&me).map(Untrusted::said_of_own)
    }

    /// Refused while this person's own identity is frozen: their devices
    /// make no new space (D154 amended, `identity.md#contested-identities`).
    /// What they have stays readable.
    pub fn no_new_space_while_frozen(&self) -> anyhow::Result<()> {
        let frozen = self.identity.as_ref().is_some_and(|i| i.log.state().frozen);
        anyhow::ensure!(
            !frozen,
            "Two people replaced your recovery words and nobody can decide which is you: \
             your devices make no new space. What you have stays readable"
        );
        Ok(())
    }

    /// The members of `space` this device knows to be frozen, where this
    /// person owns it: they are to be told to succeed the space without
    /// them (D146, `spaces.md#a-member-who-can-no-longer-be-trusted`). It
    /// is the one thing that stops a stolen key nobody removed from writing
    /// there with old parents, from before the cut. Sorted.
    pub fn to_succeed_without(&self, space: &SpaceId) -> Vec<[u8; 32]> {
        let Some(me) = self.me() else {
            return Vec::new();
        };
        let sp = self.spaces.get(space).and_then(|h| h.space.as_ref());
        if sp.is_none_or(|sp| sp.owner() != Some(me) || sp.ended()) {
            return Vec::new();
        }
        let frozen = self.frozen_members(space).into_iter().map(|f| f.who);
        let mut out: Vec<[u8; 32]> = frozen.filter(|who| *who != me).collect();
        out.sort();
        out
    }

    /// The members of `space` this device knows to be frozen and who have
    /// not left, each with the members their valid `add_member` entries
    /// added, but for this person, so that those can be checked, and whether they are its
    /// owner (`spaces.md#a-member-who-can-no-longer-be-trusted`). Where
    /// this person owns the space, software offers them a succession
    /// without each; where the frozen member is the owner, there is no one
    /// to, and the others are told.
    pub fn frozen_members(&self, space: &SpaceId) -> Vec<FrozenMember> {
        let Some(sp) = self.spaces.get(space).and_then(|h| h.space.as_ref()) else {
            return Vec::new();
        };
        let owner = sp.owner();
        let me = self.identity.as_ref().map(|i| i.id());
        let mut out = Vec::new();
        for who in sp.present() {
            if self.untrusted(&who) != Some(Untrusted::Frozen) {
                continue;
            }
            let mut added: Vec<[u8; 32]> = sp
                .judge()
                .valid_adds()
                .into_iter()
                .filter(|(m, _)| *m != who && Some(*m) != me)
                .filter(|(_, add)| sp.entry(add).is_some_and(|e| e.author() == who))
                .map(|(m, _)| m)
                .collect();
            added.sort();
            added.dedup();
            out.push(FrozenMember {
                who,
                added,
                owner: owner == Some(who),
            });
        }
        out
    }

    /// The members of `space` a frozen member added whom this device did not
    /// hold as a member there when it learned of the freeze: a writer wraps
    /// a new epoch for none of them (D146, amended 2026-12-10;
    /// `spaces.md#a-member-who-can-no-longer-be-trusted`), and a host that
    /// is a device of this person's serves them nothing by a token (D150).
    /// The additions stay valid: only the key is kept from them, and the
    /// owner decides whom to carry when succeeding the space.
    ///
    /// Each valid `add_member` that names them counts. One written by a
    /// frozen member counts for them where this device held them as a
    /// member when it learned of that freeze; one by anyone else always
    /// does. Someone with no `add_member` that counts for them is withheld.
    /// Whoever only a genesis names is not: nothing adds them afterwards.
    /// A space this device first held after it learned of the freeze held
    /// no one then. This person is never among them. Sorted.
    pub fn withheld(&self, space: &SpaceId) -> Vec<[u8; 32]> {
        if !self.logs.iter().any(|st| st.frozen) {
            return Vec::new();
        }
        let Some(sp) = self.spaces.get(space).and_then(|h| h.space.as_ref()) else {
            return Vec::new();
        };
        let me = self.me();
        let in_space = hex::encode(space);
        let mut counts: BTreeMap<[u8; 32], bool> = BTreeMap::new();
        for (who, add) in sp.judge().valid_adds() {
            let Some(by) = sp.entry(&add).map(|e| e.author()) else {
                continue;
            };
            let ok = self.untrusted(&by) != Some(Untrusted::Frozen)
                || self
                    .freezes
                    .get(&hex::encode(by))
                    .and_then(|spaces| spaces.get(&in_space))
                    .is_some_and(|held| held.contains(&hex::encode(who)));
            *counts.entry(who).or_default() |= ok;
        }
        let mut out: Vec<[u8; 32]> = counts
            .into_iter()
            .filter(|(who, ok)| !ok && Some(*who) != me && !sp.has_left(who))
            .map(|(who, _)| who)
            .collect();
        out.sort();
        out
    }

    /// Notes, for each identity this device has just learned is frozen,
    /// the members of each space it holds them in, as it holds them now:
    /// what [`Core::withheld`] judges their additions by (D146, amended).
    /// Taken after the logs are read and before the spaces are judged
    /// again with them, and kept on disk.
    fn note_freezes(&mut self) {
        let me = self.me();
        let new: Vec<[u8; 32]> = self
            .logs
            .iter()
            .filter(|st| st.frozen && Some(st.identity) != me)
            .map(|st| st.identity)
            .filter(|who| !self.freezes.contains_key(&hex::encode(who)))
            .collect();
        if new.is_empty() {
            return;
        }
        for who in new {
            let mut held = BTreeMap::new();
            for (id, h) in &self.spaces {
                let Some(sp) = h.space.as_ref() else { continue };
                if !sp.validity().identities().contains(&who) {
                    continue;
                }
                let members = sp.present().iter().map(hex::encode).collect();
                held.insert(hex::encode(id), members);
            }
            tracing::info!(
                "{} is frozen: noting whom {} space(s) held",
                short(&who),
                held.len()
            );
            self.freezes.insert(hex::encode(who), held);
        }
        self.save_freezes();
    }

    fn save_freezes(&self) {
        let saved = serde_json::to_vec(&self.freezes)
            .map_err(std::io::Error::other)
            .and_then(|b| crate::paths::write_private(&self.paths.freezes(), &b, 0o600));
        if let Err(e) = saved {
            tracing::warn!("keeping whom the spaces held at a freeze: {e}");
        }
    }

    /// What [`Core::note_freezes`] kept. A file that cannot be read is
    /// said so, and read as nothing noted.
    fn load_freezes(paths: &Paths) -> BTreeMap<String, BTreeMap<String, BTreeSet<String>>> {
        let Ok(bytes) = std::fs::read(paths.freezes()) else {
            return BTreeMap::new();
        };
        serde_json::from_slice(&bytes).unwrap_or_else(|e| {
            tracing::error!("{}: {e}; read as nothing noted", paths.freezes().display());
            BTreeMap::new()
        })
    }

    /// The members of `space` whom this person refuses and who have not
    /// left: software MUST warn the person when someone adds a refused
    /// identity to a space with them (`contact.md#who-a-person-knows`),
    /// in any space, and not only where their hosts are named. Sorted.
    pub fn refused_in(&self, space: &SpaceId) -> Vec<[u8; 32]> {
        let Some(sp) = self.spaces.get(space).and_then(|h| h.space.as_ref()) else {
            return Vec::new();
        };
        let me = self.identity.as_ref().map(|i| i.id());
        let contacts = self.contacts();
        let mut out: Vec<[u8; 32]> = sp
            .present()
            .into_iter()
            .filter(|who| Some(*who) != me && account::refused(&contacts, who))
            .collect();
        out.sort();
        out.dedup();
        out
    }

    /// What the person is shown when they remove `key`, one of their own
    /// devices or admin devices, before the removal is written:
    ///
    /// - the keys it added that are in effect, which stay unless the person
    ///   removes them too (`identity.md#evaluating-a-log`);
    /// - its entries in the identity log that no other key built on, which
    ///   a removal as lost leaves out unless the person keeps them (the
    ///   same, "The remover chooses what to keep");
    /// - the members it added to spaces this device holds, which stay if
    ///   that entry was witnessed, and which the owner drops by succeeding
    ///   the space (`spaces.md#which-entries-are-valid`, "Adding is not
    ///   undone by rule"), each with the space.
    pub fn before_removing(&self, key: &KeyId) -> Removal {
        let Some(ident) = self.identity.as_ref() else {
            return Removal::default();
        };
        let me = ident.id();
        let mut members = Vec::new();
        for (id, h) in &self.spaces {
            let Some(sp) = h.space.as_ref() else {
                continue;
            };
            for (who, add) in sp.judge().valid_adds() {
                let by_it = sp.entry(&add).is_some_and(|e| sp.device_of(e) == *key);
                if by_it && who != me && !members.contains(&(*id, who)) {
                    members.push((*id, who));
                }
            }
        }
        Removal {
            keys: ident.log.added_by(key),
            unbuilt_on: ident.log.unbuilt_on(key),
            members,
        }
    }

    /// Writes a root replacement with the root of `new`, signed by `root`
    /// (`identity.md#roots`), and returns the entries written, encoded.
    ///
    /// Without `apart_from`, `root` must be the root in effect: then, as
    /// "After the phrase is exposed" in `identity.md#data-recovery` says,
    /// an entry with a fresh encryption key follows, whose recovery wraps
    /// use the new phrase's recovery key, so whoever held the old phrase
    /// reads nothing after.
    ///
    /// With `apart_from`, a replacement of `root` that the person says was
    /// not theirs, it answers it (`identity.md#contested-identities`,
    /// "Answering a theft"): the replacement's parents do not descend from
    /// that entry, and the identity is then contested, for the guardians
    /// to decide, or frozen without them. No encryption key follows: while
    /// contested, an entry of a root waits, and the current key is the
    /// last one both sides share.
    ///
    /// Either way every space is given the log as it is now. This device's
    /// next write there cites the replacement, and a space still judging
    /// by the log as it was would not count it: the person, contested or
    /// not, could write nothing that counted on their own device.
    pub fn replace_root(
        &mut self,
        root: &cardinal_crypto::RootKey,
        new: &cardinal_crypto::RecoveryPhrase,
        apart_from: Option<&EntryId>,
    ) -> anyhow::Result<Vec<Vec<u8>>> {
        let ident = self
            .identity
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("this device does not belong to anyone"))?;
        if let Some(hostile) = apart_from {
            let me = root.fingerprint();
            let st = ident.log.state();
            let theirs = ident.log.get(hostile).is_some_and(|e| e.signer() == me);
            anyhow::ensure!(
                theirs && st.is_valid(hostile),
                "that is not a replacement of the root these words make"
            );
        }
        let e1 = ident.log.replace_root(root, new, apart_from)?;
        ident.record_own(&e1)?;
        let mut out = vec![e1.encode()];
        // contested or frozen, the key stays the one from before the cut
        // (`identity.md#contested-identities`): a new one would not count,
        // and the newest this device holds need not be the one in effect
        if apart_from.is_none() && !ident.log.state().is_ambiguous() {
            let fresh = cardinal_crypto::HybridKeyPair::generate();
            let signer = new.root_signing_key();
            let e2 = ident.log.set_encryption_key(&signer, &fresh, &ident.enc)?;
            ident.record_own(&e2)?;
            out.push(e2.encode());
            if let Ok(k) = ident.log.open_encryption_key(&self.keys.device) {
                ident.enc = ident.log.key_chain(k);
            }
        }
        self.settle_all();
        Ok(out)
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
        // The other members' logs, for what they write to be judged; and
        // with a group only offered, the logs of everyone it names. Before
        // the spaces: an entry whose key a log held here does not list yet
        // is not taken (`spaces.md#authors`, D207).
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

    /// The devices the logs of this person and of those whose devices may
    /// reach this one once listed and have since removed (D287): each may
    /// make its claim, and is sent its removal before the session closes.
    pub fn removed_claims(&self) -> Vec<crate::directory::Claim> {
        let mut v: Vec<_> = self
            .identity
            .as_ref()
            .map(|i| crate::directory::removed_in(&i.log))
            .unwrap_or_default();
        for c in self.contacts().iter().filter(|c| c.connects()) {
            if let Some(o) = self.others.get(&c.identity) {
                v.extend(crate::directory::removed_in(&o.log));
            }
        }
        v
    }

    /// What a removed device, `key` of `identity`, is sent before its
    /// session closes (D287, D296): that log as far as its removal, and of
    /// the guardians' logs only the confirmations its removal rests on,
    /// each with its causal past ([`IdentityLog::removal_past`]); with the
    /// ids of the removals, to wait for. Never what was written after it:
    /// the device may be a thief's. Signed, and no secret.
    pub fn removal_objects(
        &self,
        identity: &[u8; 32],
        key: &cardinal_identity::KeyId,
    ) -> (Vec<Vec<u8>>, Vec<EntryId>) {
        let own = self.identity.as_ref().map(|i| &i.log);
        let log = match own.filter(|l| l.id() == *identity) {
            Some(l) => l,
            None => match self.others.get(identity) {
                Some(o) => &o.log,
                None => return (Vec::new(), Vec::new()),
            },
        };
        let others: Vec<&IdentityLog> = own
            .into_iter()
            .chain(self.others.values().map(|o| &o.log))
            .collect();
        let (entries, removals) = log.removal_past(key, &others);
        (entries.iter().map(|e| e.encode()).collect(), removals)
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
    /// know to be frozen (`spaces.md#distribution`), or contested, nor
    /// added by a frozen member after it learned of the freeze
    /// ([`Core::withheld`]).
    fn settle(&mut self, space: &SpaceId) {
        self.reload_unsaved(space);
        if self.account_id() == Some(*space) {
            self.drop_journals_unlisted();
            self.drop_old_unlisted();
            self.note_people_everywhere();
        } else if self.journal_id() == Some(*space) {
            self.note_people_everywhere();
        } else {
            self.note_people_in(space);
        }
        if let Some(h) = self.spaces.get_mut(space) {
            h.save_shown();
        }
        self.note_arrivals(space);
        self.judge_kept_yes(space);
        let withheld = self.withheld(space);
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
        // Whoever a new epoch is to be wrapped for, but whose log, or its
        // encryption key, is not here: no epoch is started until it is
        // ([`Holder::may_start_an_epoch`]). Someone a frozen member added
        // whom this device would wrap for no one is not waited for, nor is
        // anyone known to be frozen or contested, whom no epoch is wrapped
        // for (a frozen identity has no encryption key).
        let waited_for =
            |st: &Arc<IdentityState>| !st.frozen && !st.contested && st.encryption_key.is_none();
        h.lacking = sp
            .validity()
            .identities()
            .iter()
            .filter(|who| **who != ident.id() && !sp.has_left(who))
            .filter(|who| !withheld.contains(*who))
            .filter(|who| state(who).is_none_or(waited_for))
            .copied()
            .collect();
        h.member_keys = sp
            .validity()
            .identities()
            .iter()
            .filter(|who| **who != ident.id() && !sp.has_left(who))
            .filter_map(state)
            // Nor for anyone contested: their encryption key opens to
            // whoever holds their words (`identity.md#contested-identities`,
            // "contacts SHOULD NOT ... rotate spaces to its keys").
            .filter(|st| !st.frozen && !st.contested)
            // Nor for anyone a frozen member added whom this device did not
            // hold as a member when it learned of the freeze (D146, amended).
            .filter(|st| !withheld.contains(&st.identity))
            .filter_map(|st| Some(st.encryption_key.as_ref()?.public.clone()))
            .collect();
        h.left_out_keys = sp
            .present()
            .iter()
            .filter(|who| **who != ident.id())
            .filter_map(|who| state(who)?.encryption_key.as_ref())
            .filter(|k| !h.member_keys.contains(&k.public))
            .map(|k| key_mark(&k.public))
            .collect();
        // Since the epoch reached this device: a member's key changed, a
        // member left, or it learned that one is frozen.
        let now = Reached::now(sp, &self.logs, ident.id());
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
        // The key of each member, still given the next one, that the
        // epoch's entries say their writers knew: one since replaced, or
        // theirs now. That is the record's, whatever this device held when
        // the epoch reached it (`spaces.md#a-key-its-writer-had-not-heard-was-replaced`,
        // D354).
        let told: Vec<(String, String)> = {
            let listed = sp.keys_known_to_epoch();
            let mine = ident.enc.first().map(|k| k.public_key().fingerprint());
            let mut told = Vec::new();
            for who in sp.present() {
                let Some(st) = state(&who) else { continue };
                let Some(key) = &st.encryption_key else {
                    continue;
                };
                let now_key = key.public.fingerprint();
                // a device that does not hold its own person's key yet
                // could start no better epoch
                let behind = who == ident.id() && mine != Some(now_key);
                let id = hex::encode(who);
                if behind || now.leaves_out(&id) {
                    continue;
                }
                let is_listed = |k: &&[u8; 32]| listed.contains(&mark_of(k));
                let replaced = st.other_encryption_keys.iter().find(is_listed);
                if let Some(k) = replaced.or(Some(&now_key).filter(is_listed)) {
                    told.push((id, hex::encode(k)));
                }
            }
            told
        };
        let mut contested = Vec::new();
        let by_record = match current.as_ref().and_then(|id| h.reached.get_mut(id)) {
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
                for (who, key) in told {
                    if record.keys.get(&who) != Some(&key) {
                        record.keys.insert(who, key);
                        changed = true;
                    }
                }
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
                contested = record.newly_contested(&now);
                unkeyed || record.calls_for_a_new_epoch(&now)
            }
            None => false,
        };
        // A contest learned since calls for a new epoch at once; where
        // another device started this one, it is asked first
        // (`spaces.md#a-contest`).
        let mine = self.keys.device.key();
        let writer = sp
            .epoch_started_by()
            .and_then(|(e, who)| Some((sp.device_of(sp.entry(&e)?), who)))
            .filter(|(key, _)| *key != mine);
        // asked and answered, or found unreachable; one being asked now
        // is still to be asked, and [`Core::contests`] skips it
        let asked = current
            .as_ref()
            .is_some_and(|e| h.asked.get(e) == Some(&false));
        h.contest = (!contested.is_empty()).then(|| ContestDue {
            who: contested
                .iter()
                .filter_map(|w| hex::decode(w).ok()?.try_into().ok())
                .collect(),
            ask: writer.filter(|_| !asked),
        });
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
        let out = |who: &[u8; 32]| {
            sp.has_left(who)
                || state(who).is_some_and(|st| st.frozen || st.contested)
                || withheld.contains(who)
        };
        let theirs = |(_, who): (EntryId, [u8; 32])| who != ident.id() && out(&who);
        // Two reasons need no record, and are the same on every device
        // that holds the same entries.
        let by_entries = sp.left_since_epoch() || sp.added_beside_epoch();
        h.leave_out = by_record || by_entries || sp.epoch_started_by().is_some_and(theirs);
    }

    /// Whether a device since removed may know `secret`, a presence secret
    /// this person gives (D347): it stands in a relationship, written under
    /// an epoch that reached this device while the contact had another
    /// encryption key than now, and a removal changes that key. By this
    /// device's own account of the epoch, as whether to start a new one is
    /// (`spaces.md#when-to-rotate`): given again under the next epoch, it is
    /// known no more, on whichever of the person's devices that was done.
    pub fn told_to_a_removed_device(&self, secret: &[u8; 32]) -> bool {
        let Some(me) = self.me() else {
            return false;
        };
        let relationships = self.spaces.values().filter(|h| {
            let of = h.space.as_ref().map(|sp| sp.profile());
            of == Some(cardinal_space::Profile::RELATIONSHIP)
        });
        relationships.into_iter().any(|h| {
            let sp = h.space.as_ref().expect("open");
            let given = sp.state().reach_values(&me, relationship::PRESENCE).iter();
            let mut given = given.filter(|v| {
                let held = v.value.as_ref().and_then(|v| v.as_bytes());
                held == Some(secret.as_slice())
            });
            given.any(|v| {
                let epoch = sp.entry(&v.entry).map(|e| hex::encode(e.epoch()));
                let Some(then) = epoch.and_then(|e| h.reached.get(&e)) else {
                    return false;
                };
                let changed = |st: &Arc<IdentityState>| {
                    let was = then.keys.get(&hex::encode(st.identity));
                    let now = st.encryption_key.as_ref();
                    let now = now.map(|k| hex::encode(k.public.fingerprint()));
                    was.is_some_and(|was| now.as_ref().is_some_and(|now| now != was))
                };
                let others = self.logs.iter().filter(|st| st.identity != me);
                others.into_iter().any(changed)
            })
        })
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
        self.note_freezes();
        self.judge_all();
    }

    /// Gives every space the identity logs as they are read now. One not
    /// opened for want of its genesis author's log is tried again (D216),
    /// and told as taken late where it opens.
    fn judge_all(&mut self) {
        let spaces: Vec<SpaceId> = self.spaces.keys().copied().collect();
        let waiting: Vec<SpaceId> = spaces
            .iter()
            .filter(|s| {
                self.spaces
                    .get(*s)
                    .is_some_and(|h| h.genesis_waits.is_some())
            })
            .copied()
            .collect();
        if !waiting.is_empty() {
            let keys: Vec<HybridKeyPair> = self
                .identity
                .as_ref()
                .map(|i| {
                    i.enc
                        .iter()
                        .map(|k| HybridKeyPair::from_secret_bytes(&k.secret_bytes()))
                        .collect()
                })
                .unwrap_or_default();
            let refs: Vec<&HybridKeyPair> = keys.iter().collect();
            for space in waiting {
                let Some(h) = self.spaces.get_mut(&space) else {
                    continue;
                };
                h.rebuild(Vec::new(), &refs, &self.logs);
                if h.space.is_some() {
                    note_late(&mut self.late, space);
                }
            }
        }
        for space in &spaces {
            if let Some(h) = self.spaces.get_mut(space) {
                if let Some(sp) = h.space.as_mut() {
                    // an entry that came before the entry of its author's
                    // log it cites counts from now on
                    if sp.set_identities(self.logs.iter().cloned()) {
                        note_late(&mut self.late, *space);
                    }
                    h.version += 1;
                }
            }
            self.settle(space);
        }
        for space in self.take_late_now() {
            note_late(&mut self.late, space);
        }
    }

    /// The spaces in which entries came to count since this was last asked
    /// though none arrived, and any that take some now (D207): one judged
    /// anew with a log that came after it, one opened by a key that did, one
    /// that waited for a listing. For the service to do what it does when
    /// entries arrive.
    pub fn take_late(&mut self) -> Vec<SpaceId> {
        let mut took = std::mem::take(&mut self.late);
        for s in self.take_late_now() {
            if !took.contains(&s) {
                took.push(s);
            }
        }
        took
    }

    /// Takes, in every space, what waited for a listing that the identity
    /// logs as held now may give (D207, [`Holder::retry_unchecked`]).
    /// Returns the spaces that took something.
    fn take_late_now(&mut self) -> Vec<SpaceId> {
        let waiting: Vec<SpaceId> = self
            .spaces
            .iter()
            .filter(|(_, h)| !h.unchecked.is_empty())
            .map(|(id, _)| *id)
            .collect();
        // nearly always: the keys are not worked out for nothing
        if waiting.is_empty() {
            return Vec::new();
        }
        let keys: Vec<HybridKeyPair> = self
            .identity
            .as_ref()
            .map(|i| {
                i.enc
                    .iter()
                    .map(|k| HybridKeyPair::from_secret_bytes(&k.secret_bytes()))
                    .collect()
            })
            .unwrap_or_default();
        let refs: Vec<&HybridKeyPair> = keys.iter().collect();
        let mut took = Vec::new();
        for space in waiting {
            let n = match self.spaces.get_mut(&space) {
                Some(h) => h.retry_unchecked(&refs),
                None => 0,
            };
            if n > 0 {
                self.settle(&space);
                took.push(space);
            }
        }
        took
    }

    /// Creates a relationship space with `other`, whose log this device must
    /// hold: a genesis wrapped for both (`contact.md#accepting`). Returns its
    /// id and the sealed genesis.
    pub fn create_relationship(&mut self, other: &[u8; 32]) -> anyhow::Result<(SpaceId, Vec<u8>)> {
        let one = cardinal_identity::suites::space_suite_1();
        self.create_relationship_in(other, &one)
    }

    /// [`Core::create_relationship`] in the space suite `suite`: what a
    /// side that moves a relationship makes (D188,
    /// `contact.md#moving-a-relationship`).
    pub fn create_relationship_in(
        &mut self,
        other: &[u8; 32],
        suite: &[u8; 32],
    ) -> anyhow::Result<(SpaceId, Vec<u8>)> {
        self.no_new_space_while_frozen()?;
        let ident = self
            .identity
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("this device has no identity yet"))?;
        let theirs = self.encryption_key_of(other)?;
        let mine = ident
            .enc
            .first()
            .ok_or_else(|| anyhow::anyhow!("no encryption key"))?
            .public_key()
            .clone();
        let (space, sealed) = Space::create_in(
            suite,
            cardinal_space::Profile::RELATIONSHIP,
            &ident.log,
            &self.keys.device.space,
            &[&mine, &theirs],
            cardinal_space::relationship::genesis_ops(ident.id(), *other),
            Some(now_ms()),
        )?;
        let id = space.id();
        let bytes = sealed.encode();
        self.ingest_space(id, std::slice::from_ref(&bytes))?;
        Ok((id, bytes))
    }

    /// The current encryption key of an identity whose log this device
    /// holds. A frozen identity has none, so nothing is sealed to it (D154,
    /// `identity.md#contested-identities`): refused, saying why, by this
    /// person's name for them.
    pub fn encryption_key_of(&self, who: &[u8; 32]) -> anyhow::Result<HybridPublicKey> {
        if self.untrusted(who) == Some(Untrusted::Frozen) {
            let me = self.me().unwrap_or_default();
            let name = crate::groups::name_of(&me, &self.contacts(), &[], who);
            anyhow::bail!(
                "{}. Nothing can be sealed to them",
                Untrusted::Frozen.said_of(&name)
            );
        }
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
        let one = cardinal_identity::suites::space_suite_1();
        self.create_group_in(name, me_as, members, for_call, &one)
    }

    /// [`Core::create_group_with`] in the space suite `suite`, which this
    /// software reads (`interface.md#space-suites`, D206).
    pub fn create_group_in(
        &mut self,
        name: &str,
        me_as: &str,
        members: &[([u8; 32], String)],
        for_call: bool,
        suite: &[u8; 32],
    ) -> anyhow::Result<SpaceId> {
        use cardinal_space::group;
        anyhow::ensure!(
            cardinal_identity::suites::reads_space_suite(suite),
            "that format is one this app doesn't speak"
        );
        self.no_new_space_while_frozen()?;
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
        let (space, sealed) = Space::create_in(
            suite,
            group::GROUP,
            &ident.log,
            &self.keys.device.space,
            &refs,
            ops,
            Some(now_ms()),
        )?;
        // nor is one started too large to take anyone out of (D345)
        self.room_to_remove(&space, &[], &[])?;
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
        let ops: Vec<SpaceOp> = members
            .iter()
            .map(|(who, shown)| cardinal_space::group::create_member(who, shown, true))
            .collect();
        self.leaves_room_to_remove(space, &added, &ops)?;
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
        self.no_new_space_while_frozen()?;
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
            &self.keys.device.space,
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
        self.leaves_room_to_remove(space, &added, &[])?;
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
            let held = self.spaces.get(&g);
            // not opened until its genesis's author's log is here (D216):
            // that log is taken from whoever offers it
            if let Some(a) = held.and_then(|h| h.genesis_waits) {
                if a != me && a != *contact && !out.contains(&a) {
                    out.push(a);
                }
            }
            let Some(sp) = held.and_then(|h| h.space.as_ref()) else {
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

    /// Whether the sealed `genesis`, of a relationship space with
    /// `other`, is one this device takes as a move of the relationship
    /// whose space is `shared` (D188, `contact.md#moving-a-relationship`):
    /// its suite replaces `shared`'s and this software has it; or, where
    /// `shared` is itself such a move, of the same suite and of a smaller
    /// id: of two made at once, each device takes the smaller.
    pub fn takes_as_move(&self, genesis: &[u8], shared: &SpaceId, other: &[u8; 32]) -> bool {
        let Some(ident) = self.identity.as_ref() else {
            return false;
        };
        let Ok(sealed) = SealedEntry::decode(genesis) else {
            return false;
        };
        let Ok(new) = Space::open_genesis(&sealed, &ident.key_refs(), None) else {
            return false;
        };
        let Some(old) = self.spaces.get(shared).and_then(|h| h.space.as_ref()) else {
            return false;
        };
        let (q_new, q_old) = (new.space_suite(), old.space_suite());
        if new.profile() != cardinal_space::Profile::RELATIONSHIP || new.id() == *shared {
            return false;
        }
        if !cardinal_identity::suites::reads_space_suite(&q_new) {
            return false;
        }
        if cardinal_identity::suites::space_suite_replaces(&q_new, &q_old) {
            return true;
        }
        q_new == q_old && new.id() < *shared && self.moved_relationship(shared, other)
    }

    /// Whether the mover, whose own move is `ours` and whose record names
    /// `shared`, takes the sealed `genesis` it was answered with (D209): of
    /// the same suite as its own move, when its id is smaller; of another
    /// suite, when that suite replaces the suite of the space its record
    /// names, as any move is taken.
    pub fn takes_answered_move(&self, genesis: &[u8], ours: &SpaceId, shared: &SpaceId) -> bool {
        let Some(ident) = self.identity.as_ref() else {
            return false;
        };
        let Ok(sealed) = SealedEntry::decode(genesis) else {
            return false;
        };
        let Ok(new) = Space::open_genesis(&sealed, &ident.key_refs(), None) else {
            return false;
        };
        let Some(mine) = self.spaces.get(ours).and_then(|h| h.space.as_ref()) else {
            return false;
        };
        if new.profile() != cardinal_space::Profile::RELATIONSHIP
            || !cardinal_identity::suites::reads_space_suite(&new.space_suite())
        {
            return false;
        }
        if new.space_suite() == mine.space_suite() {
            return new.id() < *ours;
        }
        let Some(old) = self.spaces.get(shared).and_then(|h| h.space.as_ref()) else {
            return false;
        };
        cardinal_identity::suites::space_suite_replaces(&new.space_suite(), &old.space_suite())
    }

    /// Whether the sealed `genesis` begins a relationship space naming this
    /// person and `other` that this device can open: one of theirs, met in
    /// an exchange, which is a move where it is not the space the record
    /// names (D209).
    pub fn is_relationship_with(&self, genesis: &[u8], other: &[u8; 32]) -> bool {
        let (Some(ident), Some(me)) = (self.identity.as_ref(), self.me()) else {
            return false;
        };
        let Ok(sealed) = SealedEntry::decode(genesis) else {
            return false;
        };
        let Ok(sp) = Space::open_genesis(&sealed, &ident.key_refs(), None) else {
            return false;
        };
        let named = sp.named_identities();
        sp.profile() == cardinal_space::Profile::RELATIONSHIP
            && named.contains(&me)
            && named.contains(other)
    }

    /// Whether `space`, a relationship with `other`, was made by a move:
    /// another relationship space with them is held here in a suite that
    /// `space`'s replaces (D188).
    pub fn moved_relationship(&self, space: &SpaceId, other: &[u8; 32]) -> bool {
        let Some(me) = self.me() else {
            return false;
        };
        let Some(sp) = self.spaces.get(space).and_then(|h| h.space.as_ref()) else {
            return false;
        };
        let q = sp.space_suite();
        self.spaces.iter().any(|(id, h)| {
            h.space.as_ref().is_some_and(|o| {
                *id != *space
                    && o.profile() == cardinal_space::Profile::RELATIONSHIP
                    && cardinal_identity::suites::space_suite_replaces(&q, &o.space_suite())
                    && {
                        let named = o.named_identities();
                        named.contains(&me) && named.contains(other)
                    }
            })
        })
    }

    /// Notes that the relationship `old` moved to `new` here, and what
    /// `old` held then: what software shows of it from now on
    /// (`contact.md#moving-a-relationship`). Noted once: a later note
    /// changes nothing.
    pub fn note_moved(&mut self, old: &SpaceId, new: &SpaceId) {
        let Some(h) = self.spaces.get_mut(old) else {
            return;
        };
        if h.notes.moved_to.is_some() {
            return;
        }
        let Some(held) = h.space.as_ref().map(|sp| sp.shown_order().len() as u64) else {
            return;
        };
        h.notes.moved_to = Some(hex::encode(new));
        h.notes.held_at_move = Some(held);
        h.notes.moved_at = Some(now_ms());
        h.save_notes();
        tracing::info!(
            "space {}: moved to {}, {held} entries shown before it",
            short(old),
            short(new)
        );
    }

    /// Notes the moves of the relationship with `other` that this device
    /// did not take itself, as another of the person's devices took them:
    /// each relationship space with them held here, other than `current`,
    /// in a suite `current`'s replaces, moved to `current` now.
    pub fn note_moves_seen(&mut self, current: &SpaceId, other: &[u8; 32]) {
        let Some(me) = self.me() else { return };
        let Some(q) = self
            .spaces
            .get(current)
            .and_then(|h| h.space.as_ref())
            .map(|sp| sp.space_suite())
        else {
            return;
        };
        let earlier: Vec<SpaceId> = self
            .spaces
            .iter()
            .filter(|(id, h)| {
                **id != *current
                    && h.notes.moved_to.is_none()
                    && h.space.as_ref().is_some_and(|o| {
                        o.profile() == cardinal_space::Profile::RELATIONSHIP
                            && cardinal_identity::suites::space_suite_replaces(&q, &o.space_suite())
                            && {
                                let named = o.named_identities();
                                named.contains(&me) && named.contains(other)
                            }
                    })
            })
            .map(|(id, _)| *id)
            .collect();
        for old in earlier {
            self.note_moved(&old, current);
        }
    }

    /// The relationship spaces `current` was moved from, oldest first, each
    /// with how many of its entries had become valid here at the move.
    pub fn moved_from(&self, current: &SpaceId) -> Vec<(SpaceId, u64)> {
        self.moved_from_at(current)
            .into_iter()
            .map(|(id, held, _)| (id, held))
            .collect()
    }

    /// [`moved_from`](Self::moved_from), with when this device took or
    /// first saw each move, where it noted it (D225).
    pub fn moved_from_at(&self, current: &SpaceId) -> Vec<(SpaceId, u64, Option<u64>)> {
        let mut out = Vec::new();
        let mut at = *current;
        while out.len() < 16 {
            let want = hex::encode(at);
            let before = self
                .spaces
                .iter()
                .find(|(id, h)| **id != at && h.notes.moved_to.as_deref() == Some(want.as_str()));
            let Some((id, h)) = before else { break };
            if out.iter().any(|(o, _, _)| o == id) {
                break;
            }
            out.push((*id, h.notes.held_at_move.unwrap_or(0), h.notes.moved_at));
            at = *id;
        }
        out.reverse();
        out
    }

    /// The suite a move of `space` would go to, by its document's number
    /// (D290, `interface.md#space-suites`): one this software implements
    /// whose list of replaced suites names the space's suite, and for which
    /// every member's devices in effect list a space key (D187), each
    /// member's log held here. None where there is none. Who may move it
    /// is the caller's to say.
    pub fn move_to(&self, space: &SpaceId) -> Option<u64> {
        let sp = self.spaces.get(space).and_then(|h| h.space.as_ref())?;
        let from = sp.space_suite();
        let mut members: Vec<[u8; 32]> = sp
            .validity()
            .members
            .iter()
            .map(|m| m.identity)
            .filter(|m| !sp.has_left(m))
            .collect();
        members.sort_unstable();
        members.dedup();
        let state_of = |who: &[u8; 32]| -> Option<Arc<IdentityState>> {
            match self.identity.as_ref().filter(|i| i.id() == *who) {
                Some(i) => Some(i.state()),
                None => self.others.get(who).map(|o| o.log.state()),
            }
        };
        cardinal_identity::suites::space_suites()
            .into_iter()
            .filter(|s| cardinal_identity::suites::space_suite_replaces(s, &from))
            .find(|s| {
                !members.is_empty()
                    && members.iter().all(|m| {
                        state_of(m).is_some_and(|st| {
                            !st.keys.is_empty()
                                && st.keys.keys().all(|k| st.space_key_of(k, s).is_some())
                        })
                    })
            })
            .and_then(|s| cardinal_identity::suites::space_suite_number(&s))
    }

    /// The space suite of a space held and open here, by the number of
    /// its document in `suites/` (D206).
    pub fn space_suite_number_of(&self, space: &SpaceId) -> Option<u64> {
        let sp = self.spaces.get(space).and_then(|h| h.space.as_ref())?;
        cardinal_identity::suites::space_suite_number(&sp.space_suite())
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
        // One this person made with a key removed since, as they came back
        // by their words or through guardians (D341, D253), taken back from a contact who has them: valid but for that removal. Its
        // genesis is kept at once, as every space's the account lists is
        // (D253, D269).
        let carried =
            back && ours && space.validity().unwitnessed.contains(&id) && self.came_back_here();
        anyhow::ensure!(
            (space.validity().is_valid(&id) || carried)
                && author_ok
                && space.profile() == cardinal_space::Profile::RELATIONSHIP
                && adds == the_two
                && (back || !held),
            "that is not a space between the two of you"
        );
        // or some of it came, and not what begins it
        if self.spaces.get(&id).is_none_or(|h| h.space.is_none()) {
            self.ingest_space(id, &[genesis.to_vec()])?;
        }
        Ok(TakenBack {
            space: id,
            held,
            ours,
            carried,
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
        // What a store kept while it waited for its parents is held again,
        // and offered once they come.
        let mut set = MemSet::new();
        for id in locs.keys() {
            if log.get(id).is_some() || log.has_attached(id) {
                set.insert(*id);
            }
        }
        let mut id = Identity {
            log,
            enc: Vec::new(),
            file,
            locs,
            set,
        };
        if id.refresh_keys(keys) {
            id.repair_keys(keys);
        }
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

    /// Whether this identity's keys open the space `label` from `objects`,
    /// sealed entries of it: its genesis is wrapped to a key here, or an
    /// entry adds this identity to it. What a persona's service is given of
    /// the spaces its person's devices carry (`personas.rs`, D274).
    pub fn could_open(&self, label: &SpaceId, objects: &[Vec<u8>]) -> bool {
        let Some(ident) = self.identity.as_ref() else {
            return false;
        };
        let refs: Vec<&HybridKeyPair> = ident.enc.iter().collect();
        let all: Vec<SealedEntry> = objects
            .iter()
            .filter_map(|b| SealedEntry::decode(b).ok())
            .collect();
        all.iter()
            .filter(|s| s.wraps().is_some())
            .any(|s| Space::open_genesis(s, &refs, None).is_ok_and(|sp| sp.id() == *label))
            || Holder::open_added(*label, &all, &refs).is_some()
    }

    /// After the identity log changed (received or written here): reopen
    /// the encryption keys, and have every space judge again what this
    /// identity signed.
    pub fn identity_updated(&mut self) {
        let Some(ident) = self.identity.as_mut() else {
            return;
        };
        if ident.refresh_keys(&self.keys) {
            ident.repair_keys(&self.keys);
        }
        let keys: Vec<HybridKeyPair> = ident
            .enc
            .iter()
            .map(|k| HybridKeyPair::from_secret_bytes(&k.secret_bytes()))
            .collect();
        let refs: Vec<&HybridKeyPair> = keys.iter().collect();
        self.read_logs();
        self.note_freezes();
        for (id, h) in self.spaces.iter_mut() {
            let came = if h.space.is_some() {
                // A rotation can arrive before the key it is wrapped for.
                let opened = h.open_pending(&refs);
                h.version += 1;
                opened > 0
            } else {
                h.rebuild(Vec::new(), &refs, &self.logs);
                h.space.is_some()
            };
            if came {
                note_late(&mut self.late, *id);
            }
        }
        self.judge_all();
    }

    /// Installs an identity on a device that has none: one freshly created
    /// (`cardinal2 init`), or one this device was paired into or restored.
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
        // A device paired again holds the person's spaces already, and the
        // logs of others (D268, `contact.md#pairing`): opened now, with the
        // wraps the log gives its new keys. A new device holds none.
        self.load_others()?;
        self.read_logs();
        self.open_held()?;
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

    /// Whether this person has a device in effect besides this one.
    pub fn has_other_devices(&self) -> bool {
        let Some(id) = self.identity.as_ref() else {
            return false;
        };
        let st = id.state();
        let mut keys = st.keys.values();
        keys.any(|k| k.link_key.is_some() && k.key != self.keys.key())
    }

    /// The labels this device reconciles with its own devices: the
    /// identity log first, then every space, the account space last. A
    /// device catching up lists a contact once the account space is in: by
    /// then the space of their relationship is too, and what is written to
    /// them is not refused in between (node round 1219g).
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
            let account = self.account_id();
            v.extend(self.spaces.keys().filter(|l| Some(**l) != account));
            if let Some(a) = account {
                if account_first() {
                    let at = v.len() - (self.spaces.len() - 1);
                    v.insert(at, a);
                } else {
                    v.push(a);
                }
            }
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
        if let Some(h) = self.spaces.get(label) {
            return h.set.clone();
        }
        if Some(*label) == self.identity_label() {
            return self.identity.as_ref().expect("identity").set.clone();
        }
        let other = self.other(label);
        other.map(|o| o.set.clone()).unwrap_or_default()
    }

    /// One object of a set.
    pub fn get(&self, label: &[u8; 32], id: &[u8; 32]) -> Option<Vec<u8>> {
        // a space is found by its id; the logs' labels are worked out anew
        // for every look, so they come after
        if let Some(h) = self.spaces.get(label) {
            return h.get(id);
        }
        if Some(*label) == self.identity_label() {
            return self.identity.as_ref()?.get(id);
        }
        self.other(label)?.get(id)
    }

    /// Whether a set holds an id.
    pub fn has(&self, label: &[u8; 32], id: &[u8; 32]) -> bool {
        if let Some(h) = self.spaces.get(label) {
            return h.set.contains_id(id);
        }
        if Some(*label) == self.identity_label() {
            return self
                .identity
                .as_ref()
                .is_some_and(|i| i.set.contains_id(id));
        }
        self.other(label).is_some_and(|o| o.set.contains_id(id))
    }

    /// Whether to ask nobody for `id` of a set: it is held, or it is a
    /// space's and failed a check here (D346).
    pub fn has_or_refused(&self, label: &[u8; 32], id: &[u8; 32]) -> bool {
        let refused = |h: &Holder| h.failed.ids.contains(id);
        self.has(label, id) || self.spaces.get(label).is_some_and(refused)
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
        if log.state().power(&root.fingerprint()) != Some(cardinal_identity::Power::Root) {
            anyhow::bail!("these recovery words are not in that device's identity log");
        }
        let enc = log.open_with_phrase(phrase)?;
        let request = self
            .keys
            .device
            .request(identity, cardinal_identity::Power::Admin)?;
        let entry = log.add_key(&root, &request, Some(&enc))?;
        Ok((entry.encode(), entry.id()))
    }

    /// Adds sealed entries of a space, creating the holder if needed.
    pub fn ingest_space(
        &mut self,
        space: SpaceId,
        objects: &[Vec<u8>],
    ) -> anyhow::Result<Ingested> {
        anyhow::ensure!(self.identity.is_some(), "no identity");
        let first = !self.spaces.contains_key(&space);
        // whoever gives it, and however it came (D369)
        anyhow::ensure!(
            !self.refuses(&space),
            "{} was deleted, and is not taken again",
            short(&space)
        );
        self.open_space(space)?;
        let keys = self.identity.iter().flat_map(|i| &i.enc);
        let keys: Vec<&HybridKeyPair> = keys.collect();
        let h = self.spaces.get_mut(&space).expect("open");
        let mut out = h.ingest(objects, &keys, &self.logs);
        h.came(first, out.as_ref().is_ok_and(|o| o.new > 0));
        let unlisted = h.take_unlisted();
        self.settle(&space);
        if let Ok(out) = out.as_mut() {
            // Their logs are fetched, and the space reconciled again once
            // they have more; chasing parents now would only bring the same
            // entries again (D207).
            if !unlisted.is_empty() {
                out.missing_parents = false;
            }
            for a in unlisted {
                let label = identity_log_label(&a);
                let heads = self.heads(&label);
                out.unlisted.push((label, heads));
            }
        }
        out
    }

    /// Makes this device a light holder of `space`, or one again from a
    /// new checkpoint (`state.md#light-holders`). Returns the entries
    /// written, to push.
    pub fn go_light<S: cardinal_blob::ObjectStore>(
        &mut self,
        store: &S,
        space: &SpaceId,
    ) -> anyhow::Result<Vec<Vec<u8>>> {
        let ident = self
            .identity
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("this device has no identity yet"))?;
        let h = self
            .spaces
            .get_mut(space)
            .ok_or_else(|| anyhow::anyhow!("space not held"))?;
        let written = h.go_light(store, ident, &self.keys);
        self.settle(space);
        written
    }

    /// Makes this device a light holder of `space` from a checkpoint
    /// another device of its person's wrote, whose state blob holds
    /// `canonical` ([`Holder::go_light_from`]).
    pub fn go_light_from(
        &mut self,
        space: &SpaceId,
        checkpoint: &EntryId,
        canonical: &[u8],
    ) -> anyhow::Result<()> {
        let ident = self
            .identity
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("this device has no identity yet"))?;
        let h = self
            .spaces
            .get_mut(space)
            .ok_or_else(|| anyhow::anyhow!("space not held"))?;
        let done = h.go_light_from(ident, checkpoint, canonical);
        self.settle(space);
        done
    }

    /// The checkpoint by this person that this device would start from as
    /// a light holder of `space`, and its state blob
    /// ([`Holder::received_checkpoint`]).
    pub fn received_checkpoint(&self, space: &SpaceId, within: usize) -> Option<(EntryId, Record)> {
        let me = self.identity.as_ref()?.id();
        self.spaces.get(space)?.received_checkpoint(&me, within)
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

    /// The endpoints a device of this person's that is their host gives,
    /// names among them (`Daemon::names` resolves those).
    pub fn host_endpoints(&self, device: &KeyId) -> Vec<cardinal_space::grant::Endpoint> {
        self.own_hosts()
            .into_iter()
            .filter(|(_, signer)| signer == device)
            .flat_map(|(g, _)| g.endpoints)
            .collect()
    }

    /// Where a contact's device that is one of their hosts listens, from the
    /// reach nodes they wrote: what a person with no host of their own stays
    /// in touch with (`hosts.md#staying-reachable`).
    pub fn contact_host_endpoints(&self, device: &KeyId) -> Vec<cardinal_space::grant::Endpoint> {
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
                .flat_map(|r| r.endpoints.iter().cloned())
                .collect();
        }
        Vec::new()
    }

    /// Whether this device has heard that it was removed. A log this
    /// software cannot check (D112) says nothing either way.
    pub fn removed(&self) -> bool {
        self.identity.as_ref().is_some_and(|i| {
            let st = i.state();
            !st.held_unjudged() && st.power(&self.keys.key()).is_none()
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
                if space.device_of(e) == *key && e.author() == me {
                    out.push((*id, *x, e.time()));
                }
            }
        }
        out.sort_by_key(|(s, x, t)| (*t, *s, *x));
        Ok(out)
    }

    /// The latest of `xs` in `space`: those no other of them descends from,
    /// sorted. A `keep` of them covers the rest.
    fn latest_of(&self, space: &SpaceId, xs: &[EntryId]) -> Vec<EntryId> {
        let Some(sp) = self.spaces.get(space).and_then(|h| h.space.as_ref()) else {
            return Vec::new();
        };
        let mut latest = sp.dag().latest_of(xs);
        latest.sort();
        latest.dedup();
        latest
    }

    /// Each `succeed` of this person's in `space`, by entry id, whichever
    /// of their devices wrote it, and whether it counts or not.
    pub fn own_ends(&self, space: &SpaceId) -> Vec<OwnEnd> {
        let me = self.me();
        me.map(|me| self.ends_of(space, &me)).unwrap_or_default()
    }

    /// [`Core::own_ends`], for whichever author.
    fn ends_of(&self, space: &SpaceId, who: &[u8; 32]) -> Vec<OwnEnd> {
        let mut out = Vec::new();
        let Some(sp) = self.spaces.get(space).and_then(|h| h.space.as_ref()) else {
            return out;
        };
        let dag = sp.dag();
        for x in sp.ends() {
            let Some(e) = dag.get(&x).filter(|e| e.author() == *who) else {
                continue;
            };
            for o in e.ops() {
                if let SpaceOpBody::Succeed {
                    successor,
                    left_out,
                    new_owner,
                    ..
                } = o.body()
                {
                    out.push(OwnEnd {
                        entry: x,
                        to: *successor,
                        left_out: left_out.clone(),
                        new_owner: *new_owner,
                        signer: e.signer(),
                        device: sp.device_of(e),
                        time: e.time(),
                    });
                }
            }
        }
        out
    }

    /// Whether `x`, an entry of this person's in `space`, does not count
    /// because its key was removed and nothing witnessed or kept it.
    pub fn is_set_aside(&self, space: &SpaceId, x: &EntryId) -> bool {
        let sp = self.spaces.get(space).and_then(|h| h.space.as_ref());
        sp.is_some_and(|sp| sp.validity().unwitnessed.contains(x))
    }

    /// Whether the review of `who` left out `x`, an entry of theirs in
    /// `space`: it is set aside, and a `keep` of theirs marked reviewed
    /// names it, or what it builds on, as left out (D347).
    fn left_out_by_review(&self, space: &SpaceId, x: &EntryId, who: &[u8; 32]) -> bool {
        let Some(sp) = self.spaces.get(space).and_then(|h| h.space.as_ref()) else {
            return false;
        };
        sp.left_out_by(who).contains(x)
    }

    /// This person's work in `space` that awaits their review after a loss
    /// (`spaces.md#after-a-loss-the-person-reviews-each-space`, D212): each
    /// entry of theirs set aside, signed by a key their log has removed and
    /// that no witness or `keep` vouches for, that no review of theirs left
    /// out; what arrives after a review is asked about again (D347). A
    /// succession is among it (D334),
    /// its `succeed` in the space it ends and its genesis in the successor,
    /// and is one thing: where the review of either space left it out,
    /// neither half awaits anything, nor what the successor holds. A
    /// hand-on is not part of the review, nor what descends from one: a
    /// `keep` of that would keep the hand-on too. Nor is a succession where
    /// the group has moved on ([`Core::moved_on`]), or what its successor
    /// holds. By the space key that signed them, sorted.
    pub(crate) fn awaiting_review(&self, space: &SpaceId) -> BTreeMap<KeyId, Vec<EntryId>> {
        let me = self.me();
        me.map(|me| self.awaiting_review_of(space, &me))
            .unwrap_or_default()
    }

    /// [`Core::awaiting_review`], of the work of whichever author.
    fn awaiting_review_of(&self, space: &SpaceId, who: &[u8; 32]) -> BTreeMap<KeyId, Vec<EntryId>> {
        let mut out: BTreeMap<KeyId, Vec<EntryId>> = BTreeMap::new();
        let Some(sp) = self.spaces.get(space).and_then(|h| h.space.as_ref()) else {
            return out;
        };
        let unwitnessed = &sp.validity().unwitnessed;
        if unwitnessed.is_empty() {
            return out;
        }
        // begun by a succession of the person's that a review left out
        if unwitnessed.contains(space) && sp.creator() == *who {
            let from = sp.succeeds();
            let ends = from.map(|o| self.ends_of(&o, who)).unwrap_or_default();
            let mut naming = ends.iter().filter(|e| e.to == *space);
            let left_out = |o: SpaceId, x: &EntryId| self.left_out_by_review(&o, x, who);
            if left_out(*space, space)
                || naming.any(|e| from.is_some_and(|o| left_out(o, &e.entry)))
                || from.is_some_and(|o| self.moved_on(&o, who))
            {
                return out;
            }
        }
        // the ends that are no part of it
        let moved_on = self.moved_on(space, who);
        let mut apart: Vec<EntryId> = Vec::new();
        for e in self.ends_of(space, who) {
            let out =
                e.new_owner.is_some() || moved_on || self.left_out_by_review(&e.to, &e.to, who);
            if out && unwitnessed.contains(&e.entry) {
                apart.push(e.entry);
            }
        }
        let left_out = sp.left_out_by(who);
        let dag = sp.dag();
        for x in unwitnessed {
            let Some(e) = dag.get(x) else { continue };
            if e.author() != *who || left_out.contains(x) {
                continue;
            }
            if apart.iter().any(|y| dag.is_ancestor_or_self(y, x)) {
                continue;
            }
            out.entry(e.signer()).or_default().push(*x);
        }
        for xs in out.values_mut() {
            xs.sort();
        }
        out
    }

    /// Whether a succession of `space` by `who` counts, so that their group
    /// has moved on: one of theirs that waits for the review is then left
    /// out, since of two that count the one with the smaller id stands, and
    /// everyone could be moved back (D347). Never for a space with an owner
    /// other than `who`.
    fn moved_on(&self, space: &SpaceId, who: &[u8; 32]) -> bool {
        let Some(sp) = self.spaces.get(space).and_then(|h| h.space.as_ref()) else {
            return false;
        };
        let valid = &sp.validity().valid;
        sp.owner() == Some(*who)
            && self
                .ends_of(space, who)
                .iter()
                .any(|e| valid.contains(&e.entry))
    }

    /// The person's successions of `space` that await their review
    /// ([`Core::awaiting_review`]): until it keeps one, the members are back
    /// in `space`.
    pub fn moves_awaiting(&self, space: &SpaceId) -> Vec<OwnEnd> {
        let mut ends = self.own_ends(space);
        ends.retain(|e| self.is_set_aside(space, &e.entry));
        if ends.is_empty() {
            return ends;
        }
        let waiting = self.awaiting_review(space);
        ends.retain(|e| {
            let of = waiting.get(&e.signer);
            of.is_some_and(|xs| xs.binary_search(&e.entry).is_ok())
        });
        ends
    }

    /// The spaces held where this person's work from removed keys awaits
    /// their review (`spaces.md#after-a-loss-the-person-reviews-each-space`),
    /// each with the latest of those entries, those with a succession that
    /// waits first and then by space id. The latest leaves out what is
    /// shown otherwise or shows nothing, a succession and an empty entry,
    /// unless there is nothing else. A successor with nothing more than
    /// that to review is not listed beside the space it succeeds, whose
    /// review keeps its genesis; nor is a space whose every such entry is
    /// empty. A space not held yet is reviewed when it arrives.
    pub fn to_review(&self) -> Vec<(SpaceId, Vec<EntryId>)> {
        let mut out = Vec::new();
        for id in self.spaces.keys() {
            let waiting = self.awaiting_review(id);
            // a deleted one is shown nowhere (D369)
            if waiting.is_empty() || self.is_deleted(id) {
                continue;
            }
            let moves = !self.moves_awaiting(id).is_empty();
            let sp = self.spaces[id].space.as_ref().expect("open");
            // its genesis is reviewed with the space it succeeds
            let with_old = sp.succeeds().is_some_and(|o| {
                let ends = self.moves_awaiting(&o);
                ends.iter().any(|e| e.to == *id)
            });
            let all: Vec<EntryId> = waiting.into_values().flatten().collect();
            let shows = |x: &&EntryId| {
                let Some(e) = sp.dag().get(x) else {
                    return false;
                };
                let mut ops = e.ops().iter();
                !(e.ops().is_empty()
                    || (with_old && *x == id)
                    || ops.any(|o| matches!(o.body(), SpaceOpBody::Succeed { .. })))
            };
            let shown: Vec<EntryId> = all.iter().filter(shows).copied().collect();
            if shown.is_empty() && !moves {
                continue;
            }
            // What a device wrote by itself is listed only where nothing
            // else waits: "not me" from there on would keep, for good, what
            // whoever had the device did before.
            let own = crate::review::by_itself(sp, &shown);
            let done = shown.iter().filter(|x| !own.contains(*x));
            let done: Vec<EntryId> = done.copied().collect();
            let mut of = [&done, &shown].into_iter().filter(|xs| !xs.is_empty());
            let latest = self.latest_of(id, of.next().unwrap_or(&all));
            out.push((!moves, *id, latest));
        }
        out.sort_by_key(|(rest, id, _)| (*rest, *id));
        out.into_iter().map(|(_, id, xs)| (id, xs)).collect()
    }

    /// Whether `x`, in `space`, is work of this person's that awaits their
    /// review ([`Core::to_review`]).
    pub fn awaits_review(&self, space: &SpaceId, x: &EntryId) -> bool {
        self.awaiting_review(space)
            .values()
            .any(|xs| xs.binary_search(x).is_ok())
    }

    /// The person's word on their work in `space` after a loss
    /// (`spaces.md#after-a-loss-the-person-reviews-each-space`, D212): for
    /// each removed key with work there awaiting review, a `keep` marked
    /// reviewed listing the latest of its entries kept, even where it keeps
    /// none, all in one entry. Everything is kept but each entry of
    /// `not_me` ("not me from here") and every entry of the removed keys
    /// that descends from one. A succession kept so is kept in the other
    /// space too, at once ([`Core::keep_other_halves`], D334). Refused
    /// where nothing awaits review there,
    /// or where an entry of `not_me` is not among what does. Software MUST
    /// NOT call this without its person: a `keep` cannot be taken back.
    /// Returns what was written and how many entries are kept.
    pub fn review_keep(
        &mut self,
        space: &SpaceId,
        not_me: &[EntryId],
    ) -> anyhow::Result<(Written, usize)> {
        let waiting = self.awaiting_review(space);
        anyhow::ensure!(
            !waiting.is_empty(),
            "nothing of yours awaits your review there"
        );
        for x in not_me {
            anyhow::ensure!(
                waiting.values().any(|xs| xs.contains(x)),
                "{} is not among what awaits your review there",
                short(x)
            );
        }
        let me = self.me().unwrap_or_default();
        let mut overtaken = match self.moved_on(space, &me) {
            true => self.own_ends(space),
            false => Vec::new(),
        };
        overtaken.retain(|e| e.new_owner.is_none() && self.is_set_aside(space, &e.entry));
        let mut ops = Vec::new();
        let mut kept = 0;
        for (key, xs) in &waiting {
            let keep: Vec<EntryId> = {
                let sp = self.spaces.get(space).and_then(|h| h.space.as_ref());
                let dag = sp.expect("held").dag();
                xs.iter()
                    .filter(|x| !not_me.iter().any(|n| dag.is_ancestor_or_self(n, x)))
                    .copied()
                    .collect()
            };
            kept += keep.len();
            // what the person said is not theirs, and a change of the group
            // that has moved on since (D347)
            let mut left: Vec<EntryId> =
                not_me.iter().filter(|x| xs.contains(x)).copied().collect();
            let fell = overtaken.iter().filter(|e| e.signer == *key);
            left.extend(fell.map(|e| e.entry));
            left.sort();
            left.dedup();
            ops.push(SpaceOp::keep_reviewed(
                *key,
                &self.latest_of(space, &keep),
                &left,
            ));
        }
        let ident = self
            .identity
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("this device has no identity yet"))?;
        let h = self.spaces.get_mut(space).expect("held");
        let bytes = h.write_keeps(ident, &self.keys, ops)?;
        self.settle(space);
        let mut written = vec![(*space, bytes)];
        written.extend(self.keep_other_halves());
        Ok((written, kept))
    }

    /// Whether a `keep` that counts, in an entry of this person's signed by
    /// another key, covers `x` in `space`, by listing it or what descends
    /// from it.
    fn covered_by_keep(&self, space: &SpaceId, x: &EntryId) -> bool {
        let me = self.me();
        let Some(sp) = self.spaces.get(space).and_then(|h| h.space.as_ref()) else {
            return false;
        };
        let dag = sp.dag();
        let Some(key) = dag.get(x).map(|e| e.signer()) else {
            return false;
        };
        let counts = &sp.validity().author_ok;
        dag.log_order().iter().any(|y| {
            let Some(e) = dag.get(y).filter(|e| Some(e.author()) == me) else {
                return false;
            };
            counts.contains(y)
                && e.signer() != key
                && e.ops().iter().any(|o| {
                    matches!(o.body(), SpaceOpBody::Keep { key: k, entries, .. }
                        if *k == key && entries.iter().any(|l| dag.is_ancestor_or_self(x, l)))
                })
        })
    }

    /// Keeps the other half of each succession of this person's whose one
    /// half a `keep` of theirs covers and whose other half does not count
    /// (`spaces.md#a-succession-by-a-device-that-is-later-removed`, D334):
    /// the genesis in the successor for a `succeed` the review kept, and the
    /// `succeed` in the space it ends for a genesis it kept. It is the same
    /// word of the person's, so it asks nothing. The review calls it, and so
    /// does [`Core::follow`], for a space that arrives after the review. A
    /// hand-on is not one of these: only its `succeed` is kept, by a yes of
    /// its own.
    pub(crate) fn keep_other_halves(&mut self) -> Written {
        let mut wanted: Vec<(SpaceId, KeyId, EntryId)> = Vec::new();
        for old in self.spaces.keys() {
            for e in self.own_ends(old) {
                if e.new_owner.is_some() {
                    continue;
                }
                let t = self.spaces.get(&e.to).and_then(|h| h.space.as_ref());
                let Some(g) = t.and_then(|t| t.dag().get(&e.to)) else {
                    continue;
                };
                if Some(g.author()) != self.me() {
                    continue;
                }
                let first = self.is_set_aside(old, &e.entry);
                let second = self.is_set_aside(&e.to, &e.to);
                if second && !first && self.covered_by_keep(old, &e.entry) {
                    wanted.push((e.to, g.signer(), e.to));
                }
                if first && !second && self.covered_by_keep(&e.to, &e.to) {
                    wanted.push((*old, e.signer, e.entry));
                }
            }
        }
        let mut written = Vec::new();
        for (space, key, x) in wanted {
            match self.write_keep_of(&space, key, &x) {
                Ok(bytes) => written.push((space, bytes)),
                Err(e) => tracing::warn!("space {}: keeping its move: {e:#}", short(&space)),
            }
        }
        written
    }

    /// Writes a `keep` of `x` alone, which `key` signed, in `space`.
    fn write_keep_of(
        &mut self,
        space: &SpaceId,
        key: KeyId,
        x: &EntryId,
    ) -> anyhow::Result<Vec<u8>> {
        let ident = self
            .identity
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("this device has no identity yet"))?;
        let h = self
            .spaces
            .get_mut(space)
            .ok_or_else(|| anyhow::anyhow!("space not held"))?;
        let bytes = h.write_keeps(ident, &self.keys, vec![SpaceOp::keep(key, &[*x])])?;
        self.settle(space);
        Ok(bytes)
    }

    /// The hand-ons of `space` that another of this person's devices made
    /// and nothing of theirs keeps, whether they count now or fell with
    /// that device.
    pub fn hand_ons_unkept(&self, space: &SpaceId) -> Vec<OwnEnd> {
        let mine = self.my_signer_in(space);
        let mut ends = self.own_ends(space);
        ends.retain(|e| {
            e.new_owner.is_some()
                && Some(e.signer) != mine
                && !self.kept_by_me(space, &e.signer, &e.entry)
        });
        ends
    }

    /// Keeps, on its person's word, the hand-on of `old` to `new` that
    /// another of their devices made
    /// (`spaces.md#a-succession-by-a-device-that-is-later-removed`,
    /// "A hand-on is confirmed on purpose"): a `keep` of the `succeed`, on
    /// it, for the key that signed it. From then on it stands whatever
    /// becomes of that device, or stands again where that device was
    /// removed as lost. Nothing where this device made it, or where a keep
    /// of this person's already lists it. Refused where the space has gone
    /// on to another one since. Software MUST NOT call this without its
    /// person. Returns the entries written.
    pub fn keep_hand_on(&mut self, old: &SpaceId, new: &SpaceId) -> anyhow::Result<Written> {
        self.may_hand_on(old, new)?;
        let mut written = Vec::new();
        for e in self.hand_ons_unkept(old) {
            if e.to == *new {
                let bytes = self.write_keep_of(old, e.signer, &e.entry)?;
                written.push((*old, bytes));
            }
        }
        Ok(written)
    }

    /// That nothing but `new` stands in the place of `old`: what a yes to
    /// that hand-on needs.
    fn may_hand_on(&self, old: &SpaceId, new: &SpaceId) -> anyhow::Result<()> {
        let sp = self.spaces.get(old).and_then(|h| h.space.as_ref());
        let sp = sp.ok_or_else(|| anyhow::anyhow!("that space is not open here"))?;
        anyhow::ensure!(
            sp.successor().is_none_or(|s| s == *new),
            "it has moved on to another one since, and stays there"
        );
        Ok(())
    }

    /// The hand-ons that await this person's word
    /// (`spaces.md#a-succession-by-a-device-that-is-later-removed`,
    /// "A hand-on is confirmed on purpose", D334), each as the space it left
    /// and the one it moved to: that of `id` itself, where its person has
    /// not taken up what it was handed on as, and each on the way to `id`,
    /// nearest first, that another device of theirs made and no `keep` of
    /// theirs lists. One that fell with its device is not among them: it is
    /// told of with what did not stand. No other move needs their word.
    /// Spaces not held here end the walk.
    pub fn moves_to_confirm(&self, id: &SpaceId) -> Vec<(SpaceId, SpaceId)> {
        let mut out = Vec::new();
        let here = self.spaces.get(id).and_then(|h| h.space.as_ref());
        let stands = here.and_then(|sp| sp.successor());
        for e in self.hand_ons_unkept(id) {
            if Some(e.to) == stands {
                out.push((*id, e.to));
            }
        }
        let mut cur = *id;
        // a chain this long is not one a person made by hand
        for _ in 0..64 {
            let sp = self.spaces.get(&cur).and_then(|h| h.space.as_ref());
            let Some(old) = sp.and_then(|sp| sp.succeeds()) else {
                break;
            };
            if old == *id {
                break;
            }
            let stands = self.spaces.get(&old).and_then(|h| h.space.as_ref());
            let stands = stands.and_then(|sp| sp.successor()) == Some(cur);
            if stands && self.hand_ons_unkept(&old).iter().any(|e| e.to == cur) {
                out.push((old, cur));
            }
            cur = old;
        }
        out
    }

    /// The person's OK to the hand-ons they saw on the way to `id`, or of
    /// `id` itself (`seen`, each by the space it left): keeps each of them
    /// that still awaits their word ([`Core::keep_hand_on`]), and nothing
    /// else, so that one that arrived after they looked is not kept on
    /// a word given before it. Clears the note of the move once nothing is
    /// left to confirm. Software MUST NOT call this without its person.
    ///
    /// One named by the space it left alone is the one meant only where the
    /// person moved that space to one place: where their devices moved it
    /// to two, it is refused, and nothing is kept, for the window to name
    /// each by where it went too ([`Core::confirm_moves_to`]).
    pub fn confirm_moves(&mut self, id: &SpaceId, seen: &[SpaceId]) -> anyhow::Result<Written> {
        let mut pairs = Vec::new();
        for (old, to) in self.may_confirm(id) {
            if !seen.contains(&old) {
                continue;
            }
            let ends = self.own_ends(&old);
            anyhow::ensure!(
                ends.iter().all(|e| e.to == to),
                "that group was moved to more than one place: say which move was seen by \
                 where it went too (to)"
            );
            pairs.push((old, to));
        }
        self.confirm_moves_to(id, &pairs)
    }

    /// [`Core::confirm_moves`] with each hand-on the person saw named by the
    /// space it left and the space it moved to, as `to_confirm` gives them:
    /// only one that is both is kept.
    pub fn confirm_moves_to(
        &mut self,
        id: &SpaceId,
        seen: &[(SpaceId, SpaceId)],
    ) -> anyhow::Result<Written> {
        let mut said = self.may_confirm(id);
        said.retain(|m| seen.contains(m));
        // all or none
        for (old, to) in &said {
            self.may_hand_on(old, to)?;
        }
        let mut written = Vec::new();
        for (old, to) in &said {
            written.extend(self.keep_hand_on(old, to)?);
        }
        if self.moves_to_confirm(id).is_empty() {
            self.moved_seen(id);
        }
        Ok(written)
    }

    /// The hand-ons an OK given for `id` may keep: those shown to be
    /// confirmed ([`Core::moves_to_confirm`]), and those of `id` that fell
    /// with a lost device, which its person may confirm after the loss too.
    fn may_confirm(&self, id: &SpaceId) -> Vec<(SpaceId, SpaceId)> {
        let mut out = self.moves_to_confirm(id);
        for e in self.hand_ons_unkept(id) {
            if !out.contains(&(*id, e.to)) {
                out.push((*id, e.to));
            }
        }
        out
    }

    /// The name of the person's device that moved a group to `id`, a
    /// successor, where that is another device of theirs, one since removed
    /// too: who wrote the `succeed` that names it, or where the space it
    /// succeeds is not held, its genesis.
    pub fn moved_by_device(&self, id: &SpaceId) -> Option<String> {
        let sp = self.spaces.get(id)?.space.as_ref()?;
        let ends = sp.succeeds().map(|o| self.own_ends(&o)).unwrap_or_default();
        let by = ends.iter().find(|e| e.to == *id).map(|e| e.device);
        let begun = || {
            let g = sp.dag().get(id)?;
            (Some(g.author()) == self.me()).then(|| sp.device_of(g))
        };
        let key = by.or_else(begun)?;
        crate::groups::device_called(self, &key).filter(|n| !n.is_empty())
    }

    /// For a device being retired (`spaces.md#authors`, "Retired"): keeps
    /// each hand-on `key` made that stands and that nothing of this person's
    /// keeps yet, with the rest of its work ([`Core::keep_hand_on`]).
    pub fn keep_hand_ons_of(&mut self, key: &KeyId) -> Written {
        let mut mine: Vec<(SpaceId, SpaceId)> = Vec::new();
        for (id, h) in &self.spaces {
            let stands = h.space.as_ref().and_then(|sp| sp.successor());
            for e in self.hand_ons_unkept(id) {
                if e.device == *key && Some(e.to) == stands {
                    mine.push((*id, e.to));
                }
            }
        }
        let mut written = Vec::new();
        for (old, new) in mine {
            match self.keep_hand_on(&old, &new) {
                Ok(w) => written.extend(w),
                Err(e) => tracing::warn!("keeping the hand-on of {}: {e:#}", short(&old)),
            }
        }
        written
    }

    /// Whether an entry this device signed in `space` holds a `keep` for
    /// `key` that lists `x`.
    fn kept_by_me_now(&self, space: &SpaceId, key: &KeyId, x: &EntryId) -> bool {
        // a keep names the space key it keeps, and is signed by this
        // device's own
        let Some(mine) = self.my_signer_in(space) else {
            return false;
        };
        let Some(sp) = self.spaces.get(space).and_then(|h| h.space.as_ref()) else {
            return false;
        };
        let dag = sp.dag();
        dag.log_order().iter().any(|y| {
            dag.get(y).is_some_and(|e| {
                e.signer() == mine
                    && e.ops().iter().any(|o| {
                        matches!(o.body(), SpaceOpBody::Keep { key: k, entries, .. } if k == key && entries.contains(x))
                    })
            })
        })
    }

    /// What this device's signature records name its space key in `space`
    /// as: its suite 1 key's bytes, or its suite 2 key's fingerprint, by the
    /// space's suite (`suites/space-2.md#how-a-key-is-named`). `None` for a
    /// space not open here.
    pub fn my_signer_in(&self, space: &SpaceId) -> Option<KeyId> {
        let sp = self.spaces.get(space).and_then(|h| h.space.as_ref())?;
        Some(cardinal_space::entry::signer_name(
            &sp.space_suite(),
            &self.keys.space,
        ))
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
                        matches!(o.body(), SpaceOpBody::Keep { key: k, entries, .. } if k == key && entries.contains(x))
                    })
            })
        })
    }

    /// After a recovery by guardians, writes again, in every space held,
    /// each `keep` an entry of this person's holds where one of `keys`,
    /// keys their log has removed, signed that entry and nothing witnessed
    /// it: a hand-on (or any work) kept before the loss, by another of
    /// the person's devices when they confirmed it or with a retired
    /// device's work, is the person's work like any other, and stands again
    /// once kept (`spaces.md#a-succession-by-a-device-that-is-later-removed`).
    /// Only a `keep` for another key than the one that signed it is written
    /// again, and for removed keys only; the entry that carries it is not
    /// itself kept, so that nothing it rests on comes back with it. A device
    /// cannot vouch for its own past: a thief's `keep` of its own work keeps
    /// nothing. Only what another device kept stands. A `keep` marked
    /// reviewed is written again marked reviewed (D212: the same `keep`),
    /// even where what it listed is kept already. Returns the entries
    /// written.
    pub fn keep_earlier_keeps(&mut self, keys: &[KeyId]) -> anyhow::Result<Written> {
        let ident = self
            .identity
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("this device has no identity yet"))?;
        let (me, st) = (ident.id(), ident.state());
        let keys: Vec<&KeyId> = keys.iter().filter(|k| st.power(k).is_none()).collect();
        // by key, and whether it kept what it listed alone (D338)
        let mut wanted: BTreeMap<SpaceId, BTreeMap<(KeyId, bool), Vec<EntryId>>> = BTreeMap::new();
        // the keys a review of the person's before the loss named (D212):
        // their keep is written again marked reviewed, as it was
        // with what that review left out (D347)
        let mut reviewed: BTreeMap<(SpaceId, KeyId), Vec<EntryId>> = BTreeMap::new();
        for (id, h) in &self.spaces {
            let Some(sp) = h.space.as_ref() else {
                continue;
            };
            for x in &sp.validity().unwitnessed {
                let Some(e) = sp.dag().get(x) else { continue };
                if e.author() != me || !keys.contains(&&sp.device_of(e)) {
                    continue;
                }
                let suite = sp.space_suite();
                for o in e.ops() {
                    let SpaceOpBody::Keep {
                        key,
                        entries,
                        reviewed: was,
                        alone,
                        left_out,
                    } = o.body()
                    else {
                        continue;
                    };
                    // a keep names a space key, standing for the key it is
                    // listed for
                    let device = st.space_key_owner(key, &suite);
                    if *key == e.signer() || device.is_some_and(|k| st.power(&k).is_some()) {
                        continue;
                    }
                    if *was {
                        let named = reviewed.entry((*id, *key)).or_default();
                        named.extend(left_out.iter().copied());
                    }
                    let by_key = wanted.entry(*id).or_default();
                    by_key
                        .entry((*key, *alone))
                        .or_default()
                        .extend(entries.iter().copied());
                }
            }
        }
        // what a keep of this person's that counts already lists, or a
        // review of theirs that counts already says, is not said again
        for (id, by_key) in wanted.iter_mut() {
            let done = self
                .spaces
                .get(id)
                .and_then(|h| h.space.as_ref())
                .map(|sp| (sp.reviewed_keys(&me), sp.named_left_out(&me)))
                .unwrap_or_default();
            for ((key, _), xs) in by_key.iter_mut() {
                xs.sort();
                xs.dedup();
                xs.retain(|x| !self.kept_by_me_now(id, key, x));
                let mut said = false;
                if let Some(named) = reviewed.get_mut(&(*id, *key)) {
                    named.sort();
                    named.dedup();
                    named.retain(|x| !done.1.contains(&(*key, *x)));
                    said = named.is_empty() && done.0.contains(key);
                }
                if said {
                    reviewed.remove(&(*id, *key));
                }
            }
            by_key.retain(|(key, alone), xs| {
                !xs.is_empty() || (!alone && reviewed.contains_key(&(*id, *key)))
            });
        }
        wanted.retain(|_, by_key| !by_key.is_empty());
        let mut written = Vec::new();
        for (id, by_key) in wanted {
            let h = self.spaces.get_mut(&id).expect("held");
            for ((key, alone), xs) in by_key {
                let op = match alone {
                    true => SpaceOp::keep_alone(key, &xs),
                    false => match reviewed.get(&(id, key)) {
                        Some(left_out) => SpaceOp::keep_reviewed(key, &xs, left_out),
                        None => SpaceOp::keep(key, &xs),
                    },
                };
                match h.write_keeps(ident, &self.keys, vec![op]) {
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

    /// After a recovery by guardians, the account they gave back, kept
    /// whole: every entry of it that this person's removed devices wrote
    /// and nothing witnessed (`spaces.md#a-succession-by-a-device-that-is-later-removed`,
    /// "and so does the account the guardians give back, whole, with their
    /// contacts and settings"). It is not part of the review: the review
    /// is of what the person shares with others. Returns the entry written.
    pub fn keep_account_back(&mut self) -> anyhow::Result<Written> {
        let ident = self
            .identity
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("this device has no identity yet"))?;
        let me = ident.id();
        // not yet the account to `account_id`, whose genesis must count:
        // the person's own space of the account's profile
        let found = self.spaces.iter().find(|(_, h)| {
            h.profile() == Some(Profile::ACCOUNT)
                && h.space.as_ref().is_some_and(|sp| sp.creator() == me)
        });
        let Some(id) = self.account_id().or(found.map(|(id, _)| *id)) else {
            return Ok(Vec::new());
        };
        let mut by_key: BTreeMap<KeyId, Vec<EntryId>> = BTreeMap::new();
        if let Some(sp) = self.spaces.get(&id).and_then(|h| h.space.as_ref()) {
            for x in &sp.validity().unwitnessed {
                let Some(e) = sp.dag().get(x) else { continue };
                if e.author() == me {
                    by_key.entry(e.signer()).or_default().push(*x);
                }
            }
        }
        if by_key.is_empty() {
            return Ok(Vec::new());
        }
        let ops: Vec<SpaceOp> = by_key
            .iter()
            .map(|(key, xs)| SpaceOp::keep(*key, &self.latest_of(&id, xs)))
            .collect();
        let h = self.spaces.get_mut(&id).expect("held");
        let bytes = h.write_keeps(ident, &self.keys, ops)?;
        self.settle(&id);
        Ok(vec![(id, bytes)])
    }

    /// The spaces this person's account lists: their relationships, and
    /// the groups and other spaces it names.
    pub fn listed_in_account(&self) -> Vec<SpaceId> {
        let Some(acc) = self.account().and_then(|h| h.space.as_ref()) else {
            return Vec::new();
        };
        let st = acc.state();
        let mut out: Vec<SpaceId> = account::contacts(st).into_iter().map(|c| c.space).collect();
        out.extend(account::spaces(st).into_iter().map(|s| s.space));
        // but what they deleted, which this device erased or never had
        out.retain(|s| !self.refuses(s));
        out.sort();
        out.dedup();
        out
    }

    /// After a recovery by guardians (`spaces.md#after-a-loss-the-person-reviews-each-space`,
    /// "The genesis first", D212): in each space of `listed` held here,
    /// whose genesis a removed key of this person wrote and nothing keeps,
    /// a `keep` of the genesis alone, not marked reviewed, so that a
    /// relationship or a group they started carries on in the same space.
    /// A successor's genesis is not kept so: the person's review keeps it,
    /// with its `succeed` (D334). Until then the members are back in the
    /// space before, which the account names no more, the successor having
    /// taken its place: one that a listed space came after, by a `succeed`
    /// of this person's, is listed through it. Returns what was written.
    pub fn keep_geneses(&mut self, listed: &[SpaceId]) -> Written {
        let Some(me) = self.me() else {
            return Vec::new();
        };
        let listed = self.with_those_before(listed);
        let mut wanted: Vec<(SpaceId, KeyId)> = Vec::new();
        for id in &listed {
            let Some(sp) = self.spaces.get(id).and_then(|h| h.space.as_ref()) else {
                continue;
            };
            let Some(g) = sp.dag().get(id) else { continue };
            if g.author() == me
                && sp.succeeds().is_none()
                && sp.validity().unwitnessed.contains(id)
                && !self.kept_by_me(id, &g.signer(), id)
            {
                wanted.push((*id, g.signer()));
            }
        }
        let mut written = Vec::new();
        for (id, key) in wanted {
            let Some(ident) = self.identity.as_ref() else {
                break;
            };
            let h = self.spaces.get_mut(&id).expect("held");
            match h.write_keeps(ident, &self.keys, vec![SpaceOp::keep_alone(key, &[id])]) {
                Ok(bytes) => written.push((id, bytes)),
                Err(e) => tracing::debug!("keeping the genesis of {}: {e:#}", short(&id)),
            }
            self.settle(&id);
        }
        written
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

    /// The spaces where a contest calls for a new epoch at once
    /// (`spaces.md#a-contest`), and for each whom to ask first. Each is
    /// handed out once until [`Core::asked_of_contest`] says the asking is
    /// done: a space being asked about is not listed again meanwhile.
    pub fn contests(&mut self) -> Vec<(SpaceId, ContestDue)> {
        let mut out = Vec::new();
        for (id, h) in self.spaces.iter_mut() {
            let Some(c) = h.contest.clone() else { continue };
            let epoch = h
                .space
                .as_ref()
                .and_then(|s| s.current_epoch())
                .map(hex::encode);
            if let (Some(e), Some(_)) = (&epoch, &c.ask) {
                if h.asked.get(e) == Some(&true) {
                    continue;
                }
                h.asked.insert(e.clone(), true);
            }
            out.push((*id, c));
        }
        out
    }

    /// The device that started the current epoch of `space` was asked of a
    /// contest, or could not be: whatever it gave is in, and the epoch is
    /// due or not by what this device holds now.
    pub fn asked_of_contest(&mut self, space: &SpaceId) {
        if let Some(h) = self.spaces.get_mut(space) {
            let epoch = h.space.as_ref().and_then(|s| s.current_epoch());
            if let Some(e) = epoch {
                h.asked.insert(hex::encode(e), false);
            }
        }
        self.settle(space);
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
        let mut all = self.spaces.values().filter(own);
        let first = all.next()?;
        match all.next() {
            None => Some(first),
            Some(second) => Some(self.newest_account(first, [second].into_iter().chain(all))),
        }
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
                let h = self.spaces.get(&rec.space);
                let files = |h: &Holder| h.profile() == Some(Profile::FILES);
                if h.is_some_and(|h| files(h) && !self.is_old(h)) {
                    return Some(rec.space);
                }
            }
        }
        // one of this person's own, never a files space someone shared
        let own = |h: &&Holder| {
            h.profile() == Some(Profile::FILES) && self.own_alone(h) && !self.is_old(h)
        };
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
    /// The name of the person's device that recorded `c` (D242): the
    /// one whose key wrote their contact node, as the account names it.
    pub fn recorded_by(&self, c: &account::ContactRecord) -> Option<String> {
        let sp = self.account()?.space.as_ref()?;
        let n = sp.state().node(&c.node)?;
        let key = sp.device_of_id(&n.created_in)?;
        account::device_name_ever(sp.state(), &key)
    }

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
/// `CARDINAL2_TEST_ACCOUNT_FIRST_MS`, debug builds only: the account space is
/// reconciled with this person's own devices before the other spaces, as
/// before node round 1219g when its id sorted first, and that long is
/// waited after it, so that a device catching up lists its contacts well
/// before the spaces of their relationships come.
pub fn account_first_pause() -> Option<std::time::Duration> {
    if !cfg!(debug_assertions) {
        return None;
    }
    let ms = std::env::var("CARDINAL2_TEST_ACCOUNT_FIRST_MS").ok()?;
    Some(std::time::Duration::from_millis(ms.parse().ok()?))
}

fn account_first() -> bool {
    account_first_pause().is_some()
}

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

    /// A person with one device, as `cardinal2 init` leaves it.
    struct Person {
        _dir: tempfile::TempDir,
        core: Core,
        /// The key of their recovery words, which nobody's device holds.
        root: cardinal_crypto::RootKey,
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

        /// A copy of this person's identity log, as another of their
        /// devices holds it.
        fn log_copy(&self) -> IdentityLog {
            let all = self.log();
            let genesis = IdentityEntry::decode(&all[0]).unwrap();
            let mut log = IdentityLog::from_genesis(genesis).unwrap();
            for e in &all[1..] {
                log.insert_bytes(e).unwrap();
            }
            log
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
                &self.core.keys.device.space,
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

    /// Node round 1219g: with its own devices a device reconciles the
    /// account space after every other space, whatever its id, so that a
    /// device catching up has the spaces of its person's relationships by
    /// the time it lists their contacts.
    #[test]
    fn the_account_space_is_reconciled_last() {
        // one whose account's id does not sort last already
        let me = (0..20)
            .map(|_| Person::new())
            .find(|p| p.core.spaces.keys().last() != p.core.account_id().as_ref())
            .expect("an account space whose id sorts before another");
        let account = me.core.account_id().unwrap();
        let labels = me.core.labels();
        assert_eq!(labels.first(), me.core.identity_label().as_ref());
        assert_eq!(labels.last(), Some(&account));
        for id in me.core.spaces.keys() {
            assert_eq!(labels.iter().filter(|l| *l == id).count(), 1);
        }
    }

    /// Bo's log as one of Ana's own devices pushes it to another of hers
    /// that does not know Bo yet, ascending by the ids its holders
    /// reconcile it by, its entries' ids; and those objects as the other
    /// device reads them, by the ids it checks them against.
    struct PushedLog {
        ana: Person,
        label: [u8; 32],
        named: MemSet,
        pushed: Vec<Vec<u8>>,
        sized: Vec<(Option<[u8; 32]>, usize)>,
    }

    fn a_log_pushed_to_a_device_that_does_not_know_it() -> PushedLog {
        use crate::net::{ids_as, is_log, Access};
        let ana = Person::new();
        let bo = Person::new();
        let label = identity_log_label(&bo.id());
        assert!(ana.core.other_of_label(&label).is_none());
        let named = bo.core.set(&bo.core.identity_label().unwrap());
        assert!(named.len() > 1, "a log of one entry orders itself");
        let pushed: Vec<Vec<u8>> = named
            .iter()
            .map(|id| bo.core.get(&bo.core.identity_label().unwrap(), id).unwrap())
            .collect();
        let log = is_log(&ana.core, label, Access::Full, &pushed);
        let sized = ids_as(log, &pushed)
            .into_iter()
            .zip(pushed.iter().map(Vec::len))
            .collect();
        PushedLog {
            ana,
            label,
            named,
            pushed,
            sized,
        }
    }

    /// `sync.md#sets`, `identity.md#distribution`: a device just paired is
    /// given a contact's log by one of its own devices, which names it
    /// first, before the account space that names the contact has come.
    /// Asked for with `push me`, what is pushed of it keeps the rules of
    /// `sync.md#the-difference`. Read as the BLAKE3 of the bytes, it was "a
    /// pushed object push me did not name".
    #[test]
    fn a_log_asked_for_from_an_own_device_is_read_by_its_entries_ids() {
        use crate::net::{is_log, Access};
        use cardinal_sync::exchange::{Opener, Responder, Step, Tuning};
        let PushedLog {
            ana,
            label,
            named,
            pushed,
            sized,
        } = a_log_pushed_to_a_device_that_does_not_know_it();
        // the device it paired with opens the exchange; this one answers
        let (_, first) = Opener::new(label, named.clone(), None, 64, None);
        let mut responder = Responder::new(label, MemSet::new(), Tuning::default());
        let mut lack = None;
        for m in &first {
            if let Step::Difference { lack: l, .. } = responder.on_message(m).unwrap() {
                lack = Some(l);
            }
        }
        let lack = lack.expect("a list of ids is decoded at once");
        assert_eq!(lack, named.iter().copied().collect::<Vec<_>>());
        responder.answer(lack, Vec::new());
        responder.on_objects(&sized).unwrap();
        assert!(responder.unanswered().is_empty());

        // Never a space held here, nor from a peer that is not Ana's own
        // device: those are read as they were.
        let account = ana.core.account_id().unwrap();
        assert!(!is_log(&ana.core, account, Access::Full, &pushed));
        assert!(!is_log(&ana.core, label, Access::Read, &pushed));
        assert!(!is_log(&ana.core, label, Access::Offered, &pushed));
    }

    /// As above, where this device opens the exchange, naming a stripe, as
    /// it does to fetch the log of a space's author it lacks: what is
    /// pushed of the stripe unasked keeps the rules of
    /// `sync.md#the-difference`. Read as the BLAKE3 of the bytes, it was
    /// "pushed objects out of ascending order" (or, by chance, ids that
    /// are not the entries').
    #[test]
    fn a_log_pushed_unasked_by_an_own_device_is_read_by_its_entries_ids() {
        use cardinal_sync::exchange::Opener;
        use cardinal_sync::Stripe;
        let PushedLog {
            label,
            named,
            sized,
            ..
        } = a_log_pushed_to_a_device_that_does_not_know_it();
        let (mut opener, _) = Opener::new(label, MemSet::new(), None, 64, Some(Stripe::ALL));
        opener.on_objects(&sized).unwrap();
        let ids: Vec<Option<[u8; 32]>> = sized.iter().map(|(id, _)| *id).collect();
        let want: Vec<Option<[u8; 32]>> = named.iter().map(|id| Some(*id)).collect();
        assert_eq!(ids, want);
    }

    /// D112 (`evolution.md#a-base-a-device-does-not-know`): once Bo's log
    /// names a base this software does not know, Ana's device relies on
    /// nothing of it: no key of his counts, what he writes in their space
    /// waits as if his log were not here, and her contacts list says to
    /// update. His own device cannot sign either, and does not call itself
    /// removed.
    /// `identity.md#the-identity-encryption-key`, "Checking": a key chain
    /// that is not the key it claims to be is found, and an admin device
    /// writes a fresh key whose chain carries every key it holds, once.
    #[test]
    fn a_key_chain_that_is_not_the_key_it_claims_is_put_right() {
        let mut a = Person::new();
        let first = a.enc().fingerprint();
        // another device of theirs (here the root) writes a new key whose
        // chain carries a stranger's key, not the first
        let mut copy = a.log_copy();
        let stranger = HybridKeyPair::generate();
        let bad = copy
            .repair_encryption_key(&a.root, &HybridKeyPair::generate(), &[stranger])
            .unwrap();
        a.core.ingest_identity(&[bad.encode()], None).unwrap();

        let me = a.core.keys.device.key();
        let ident = a.core.identity.as_ref().unwrap();
        let cur = ident.state().encryption_key.clone().unwrap();
        assert_ne!(cur.entry, bad.id(), "nothing put the wrong chain right");
        assert!(ident.log.dag().is_ancestor(&bad.id(), &cur.entry));
        assert_eq!(ident.log.get(&cur.entry).unwrap().signer(), me);
        let held = ident.log.open_keys(&a.core.keys.device);
        assert_eq!(held.wrong, vec![bad.id()]);
        assert!(held.all_reached && !held.needs_repair());
        let fps: Vec<[u8; 32]> = ident
            .enc
            .iter()
            .map(|k| k.public_key().fingerprint())
            .collect();
        assert_eq!(fps[0], cur.public.fingerprint());
        assert!(fps.contains(&first));
        let written = ident.all_entries().len();

        // nothing more is written, on a restart either
        let paths = Paths::at(a._dir.path());
        let again = Core::load(&paths, a.core.keys.clone()).unwrap();
        assert_eq!(
            again.identity.as_ref().unwrap().all_entries().len(),
            written
        );
    }

    /// D178, D199 (`contact.md#accepting`): once Bo's log, from anyone,
    /// shows that the device Ana met him through was removed, and nothing
    /// kept what it wrote in their relationship, her record of him is
    /// marked. Before, and while that device counts, it is not.
    #[test]
    fn a_contact_met_through_a_device_since_removed_is_marked() {
        use cardinal_space::account::Regard;
        let (mut ana, mut bo) = (Person::new(), Person::new());
        ana.meets(&bo);
        bo.meets(&ana);
        let (id, genesis) = ana.core.create_relationship(&bo.id()).unwrap();
        bo.core.accept_relationship(&genesis, &ana.id()).unwrap();
        let hello = bo.says(&id, "hello");
        ana.core.ingest_space(id, &[hello]).unwrap();
        let account = ana.core.account_id().unwrap();
        let op =
            account::create_contact_for(&bo.id(), "Bo", None, &id, Regard::default(), None, None);
        ana.core.write_entry(&account, vec![op]).unwrap();
        let record = |a: &Person| {
            let all = a.core.contacts();
            all.into_iter().find(|c| c.identity == bo.id()).unwrap()
        };
        assert!(!ana.core.met_device_removed(&record(&ana)));
        // his device is removed, by his words, and nothing keeps its work
        let mut copy = bo.log_copy();
        let device = bo.core.keys.device.key();
        let removal = copy.remove_key(&bo.root, &device).unwrap();
        ana.core.ingest_other(bo.id(), &[removal.encode()]).unwrap();
        assert!(ana.core.met_device_removed(&record(&ana)));
    }

    /// D263 (`profiles.md#account`, contact field 13): a recovery helper
    /// met a guardian through an invitation for whomever they named (32
    /// zero bytes). Until the guardian's proposal names the identity the
    /// record keeps the zeros; once it does, the record names it, as the
    /// guardian's side does from the start. One for someone else is left.
    #[test]
    fn the_helper_records_whom_the_proposal_names() {
        let anyone = [0u8; 32];
        let (mut helper, mut bo) = (Person::new(), Person::new());
        helper.meets(&bo);
        bo.meets(&helper);
        let (rel, genesis) = bo.core.create_relationship(&helper.id()).unwrap();
        helper.core.accept_relationship(&genesis, &bo.id()).unwrap();
        let account = helper.core.account_id().unwrap();
        let op = account::create_contact_for(
            &bo.id(),
            "",
            None,
            &rel,
            account::Regard::default(),
            None,
            Some(&anyone),
        );
        helper.core.write_entry(&account, vec![op]).unwrap();
        let ana = [0xa1; 32];
        assert!(
            helper.core.recovery_named(&ana, &anyone).is_empty(),
            "no proposal yet"
        );
        // bo's persona proposes, naming ana
        let op = relationship::create_proposal(&ana, &[[1; 32]], &[2; 32]);
        let (_, proposal) = bo.core.write_entry(&rel, vec![op]).unwrap();
        helper.core.ingest_space(rel, &[proposal]).unwrap();
        assert!(helper.core.recovery_named(&[0xb2; 32], &anyone).is_empty());
        let ops = helper.core.recovery_named(&ana, &anyone);
        assert_eq!(ops.len(), 1);
        helper.core.write_entry(&account, ops).unwrap();
        let c = helper
            .core
            .contacts()
            .into_iter()
            .find(|c| c.identity == bo.id());
        assert_eq!(c.unwrap().recovery_of, Some(ana), "as the guardian's side");
        assert!(helper.core.recovery_named(&ana, &anyone).is_empty(), "once");
    }

    /// D203 #5 (`contact.md#reaching-a-contact-again`): a relationship
    /// whose genesis was made by a device since removed, and kept by
    /// nobody, no longer counts; one whose genesis the other side made
    /// still does.
    #[test]
    fn a_relationship_made_by_a_removed_device_no_longer_counts() {
        let (mut ana, mut bo) = (Person::new(), Person::new());
        ana.meets(&bo);
        bo.meets(&ana);
        let (by_bo, genesis) = bo.core.create_relationship(&ana.id()).unwrap();
        ana.core.accept_relationship(&genesis, &bo.id()).unwrap();
        let (by_ana, genesis) = ana.core.create_relationship(&bo.id()).unwrap();
        bo.core.accept_relationship(&genesis, &ana.id()).unwrap();
        assert!(ana.core.relationship_counts(&by_bo));
        let mut copy = bo.log_copy();
        let device = bo.core.keys.device.key();
        let removal = copy.remove_key(&bo.root, &device).unwrap();
        ana.core.ingest_other(bo.id(), &[removal.encode()]).unwrap();
        assert!(!ana.core.relationship_counts(&by_bo));
        assert!(ana.core.relationship_counts(&by_ana));
        assert!(ana.core.relationship_counts(&[9; 32]), "not held");
    }

    /// D209 (`contact.md#moving-a-relationship`, "Two moves at once"): Ana
    /// and Bo move their relationship to suite 2 at the same time. Bo's
    /// record names his own move already, and still he takes Ana's where
    /// its id is the smaller; Ana, answered with Bo's, takes it where its
    /// id is the smaller. Exactly one side takes the other's, and both end
    /// in the space with the smaller id. A genesis of the old suite is no
    /// move for either.
    #[test]
    fn two_moves_at_once_settle_on_the_smaller_id() {
        let (mut ana, mut bo) = (Person::new(), Person::new());
        ana.meets(&bo);
        bo.meets(&ana);
        let (old, genesis) = ana.core.create_relationship(&bo.id()).unwrap();
        bo.core.accept_relationship(&genesis, &ana.id()).unwrap();
        let two = cardinal_identity::suites::space_suite_2();
        let (by_ana, g_ana) = ana.core.create_relationship_in(&bo.id(), &two).unwrap();
        let (by_bo, g_bo) = bo.core.create_relationship_in(&ana.id(), &two).unwrap();
        // Bo's record names his own move: `shared` is his new space
        let bo_takes = bo.core.takes_as_move(&g_ana, &by_bo, &ana.id());
        let ana_takes = ana.core.takes_answered_move(&g_bo, &by_ana, &old);
        assert_eq!(
            bo_takes,
            by_ana < by_bo,
            "bo takes ana's when it is smaller"
        );
        assert_eq!(
            ana_takes,
            by_bo < by_ana,
            "ana takes bo's when it is smaller"
        );
        assert!(bo_takes ^ ana_takes, "exactly one side takes the other's");
        // the old space's genesis is no move
        let (_, g_old) = (
            old,
            ana.core.spaces[&old]
                .space
                .as_ref()
                .unwrap()
                .sealed(&old)
                .unwrap()
                .encode(),
        );
        assert!(!ana.core.takes_answered_move(&g_old, &by_ana, &old));
        assert!(!bo.core.takes_as_move(&g_old, &by_bo, &ana.id()));
        // nor is one in a suite that replaces nothing of the record's
        let (_, g_one) = ana.core.create_relationship(&bo.id()).unwrap();
        assert!(!bo.core.takes_as_move(&g_one, &by_bo, &ana.id()));
        // and each sees the other's as a relationship with them
        assert!(ana.core.is_relationship_with(&g_bo, &bo.id()));
        assert!(!ana.core.is_relationship_with(&g_bo, &[7; 32]));
    }

    /// D196 (`identity.md#the-identity-encryption-key`): a writer chains
    /// the tips it holds and goes on without one it lacks; the device that
    /// holds a tip the current key's chain does not reach writes the next
    /// key, chaining it with every other.
    #[test]
    fn a_tip_the_writer_lacks_is_chained_by_the_device_that_holds_it() {
        let mut a = Person::new();
        let copy_of = |k: &HybridKeyPair| HybridKeyPair::from_secret_bytes(&k.secret_bytes());
        let e0 = copy_of(a.core.identity.as_ref().unwrap().enc.first().unwrap());
        // elsewhere (here the root, on a copy of the log), the key changes
        // twice, at once with this device's change, which it never holds
        let mut copy = a.log_copy();
        let r1 = HybridKeyPair::generate();
        let first = copy
            .set_encryption_key(&a.root, &r1, std::slice::from_ref(&e0))
            .unwrap();
        let r2 = HybridKeyPair::generate();
        let second = copy
            .set_encryption_key(&a.root, &r2, &[copy_of(&r1), copy_of(&e0)])
            .unwrap();
        // this device's own change
        let mine = HybridKeyPair::generate();
        let mine_fp = mine.public_key().fingerprint();
        {
            let keys = a.core.keys.clone();
            let ident = a.core.identity.as_mut().unwrap();
            let e = ident
                .log
                .set_encryption_key(&keys.device.signing, &mine, &ident.enc)
                .unwrap();
            ident.record_own(&e).unwrap();
        }
        a.core.identity_updated();
        a.core
            .ingest_identity(&[first.encode(), second.encode()], None)
            .unwrap();
        // whichever is current, this device held a key its chain did not
        // reach, and wrote the next, which reaches every one
        let ident = a.core.identity.as_ref().unwrap();
        let cur = ident.state().encryption_key.clone().unwrap();
        let me = a.core.keys.device.key();
        assert_eq!(
            ident.log.get(&cur.entry).unwrap().signer(),
            me,
            "no key was written"
        );
        assert!(ident.log.dag().is_ancestor(&second.id(), &cur.entry));
        let held = ident.log.open_keys(&a.core.keys.device);
        assert!(held.all_reached);
        let reached: Vec<[u8; 32]> = ident
            .log
            .key_chain(copy_of(&held.keys[0]))
            .iter()
            .map(|k| k.public_key().fingerprint())
            .collect();
        for fp in [
            mine_fp,
            r1.public_key().fingerprint(),
            r2.public_key().fingerprint(),
        ] {
            assert!(reached.contains(&fp));
        }
    }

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
            "This app can't check Bo's identity: it uses a format this app doesn't read"
        );
        // his own device holds its log unchecked too
        assert!(!bo.core.removed());
        assert!(bo.core.write_entry(&id, vec![]).is_err());
    }

    /// Two entries of `p`'s log, the second following the first, as their
    /// device signs them: neither in the log yet.
    fn two_entries(p: &Person) -> (Vec<u8>, Vec<u8>) {
        let heads = p.core.identity.as_ref().unwrap().log.heads();
        let key = &p.core.keys.device.signing;
        let first = cardinal_identity::EntryBuilder::new(p.id(), &heads)
            .sign(key)
            .unwrap();
        let second = cardinal_identity::EntryBuilder::new(p.id(), &[first.id()])
            .sign(key)
            .unwrap();
        (first.encode(), second.encode())
    }

    fn sid(bytes: &[u8]) -> EntryId {
        IdentityEntry::decode(bytes).unwrap().id()
    }

    /// `sync.md#fetching-objects`: an identity entry whose parents are not
    /// here is held, and not stored or offered, until they come: whoever
    /// sent it may have made up the parents.
    #[test]
    fn an_identity_entry_is_stored_only_once_its_parents_are_here() {
        let (mut ana, bo) = (Person::new(), Person::new());
        ana.meets(&bo);
        // his log, at hers
        let (first, second) = two_entries(&bo);
        ana.core
            .ingest_other(bo.id(), std::slice::from_ref(&second))
            .unwrap();
        let other = &ana.core.others[&bo.id()];
        assert!(
            !other.set.contains_id(&sid(&second)),
            "offered while waiting"
        );
        assert!(other.get(&sid(&second)).is_none(), "stored while waiting");
        ana.core
            .ingest_other(bo.id(), std::slice::from_ref(&first))
            .unwrap();
        let other = &ana.core.others[&bo.id()];
        for e in [&first, &second] {
            assert!(other.set.contains_id(&sid(e)));
            assert_eq!(other.get(&sid(e)).as_deref(), Some(&e[..]));
        }
        // her own log
        let (first, second) = two_entries(&ana);
        ana.core
            .ingest_identity(std::slice::from_ref(&second), None)
            .unwrap();
        let own = ana.core.identity.as_ref().unwrap();
        assert!(!own.set.contains_id(&sid(&second)), "offered while waiting");
        assert!(own.get(&sid(&second)).is_none(), "stored while waiting");
        ana.core
            .ingest_identity(std::slice::from_ref(&first), None)
            .unwrap();
        let own = ana.core.identity.as_ref().unwrap();
        for e in [&first, &second] {
            assert!(own.set.contains_id(&sid(e)));
            assert_eq!(own.get(&sid(e)).as_deref(), Some(&e[..]));
        }
    }

    /// Anyone who may send Bo's log to Ana, any contact who shares a space
    /// with him, can write into it. An entry signed by a key his log never
    /// names, or a `recover` naming his device that his device did not
    /// sign, can never count: it is refused before it is kept, so it is
    /// neither stored nor passed on, and his device keeps its power.
    #[test]
    fn junk_in_someone_elses_log_is_neither_kept_nor_passed_on() {
        let (mut ana, bo) = (Person::new(), Person::new());
        ana.meets(&bo);
        let heads = bo.core.identity.as_ref().unwrap().log.heads();
        let stranger = cardinal_crypto::DeviceKey::generate();
        let enc = HybridKeyPair::generate();
        let named = cardinal_crypto::RootKey::from_material(&[77; 80]);
        let recover = cardinal_identity::IdentityOp::recover(
            named.public_key(),
            &[],
            enc.public_key(),
            bo.id(),
            enc.public_key(),
        );
        let junk = [
            cardinal_identity::EntryBuilder::new(bo.id(), &heads).op(recover),
            cardinal_identity::EntryBuilder::new(bo.id(), &heads),
        ]
        .map(|b| b.sign(&stranger).unwrap().encode());
        let size = |a: &Person| {
            std::fs::metadata(a.core.paths.others().join(hex::encode(bo.id())))
                .unwrap()
                .len()
        };
        let before = size(&ana);
        assert!(!ana.core.ingest_other(bo.id(), &junk).unwrap());
        let other = &ana.core.others[&bo.id()];
        for j in &junk {
            assert!(!other.set.contains_id(&sid(j)));
            assert!(other.get(&sid(j)).is_none());
        }
        assert_eq!(size(&ana), before, "something was written");
        let st = other.log.state();
        assert_eq!(
            st.power(&bo.core.keys.key()),
            Some(cardinal_identity::Power::Admin)
        );
    }

    /// D346: a sealed entry that fails a check is dropped, and its sealed id
    /// remembered, so that it is neither counted as held nor fetched again,
    /// here and after a restart; whether few came or many. The real entry a
    /// forged copy has the id of is still taken, and one that only cannot be
    /// opened yet is kept.
    #[test]
    fn what_fails_a_check_is_dropped_and_not_asked_for_again() {
        let ([mut ana, mut bo, _], g) = family();
        let real = bo.says(&g, "hello");
        let (forged, tampered, unopened) = {
            let sp = bo.space(&g);
            let s = SealedEntry::decode(&real).unwrap();
            let e = s.open(sp.keyring(), &[]).unwrap().0;
            let epoch = sp.keyring().get(&s.epoch()).unwrap();
            let mut plain = e.try_signed().unwrap().encode();
            *plain.last_mut().unwrap() ^= 1;
            let forged = SealedEntry::seal_bytes(plain, epoch, None).unwrap();
            // its id is the real one's, which does not cover the signature
            let opened = forged.open(sp.keyring(), &[]);
            assert!(matches!(opened, Err(cardinal_space::Error::BadSignature)));
            // the ciphertext changed, by whoever has no key
            let r = Record::decode(&real).unwrap();
            let mut c = r.bytes(3).unwrap().to_vec();
            c[0] ^= 1;
            let tampered = r.clone().without(&[3]).with(3, c.clone()).encode();
            // and one of an epoch nobody here has the key of
            let unopened = r.without(&[1, 3]).with(1, [7u8; 16]).with(3, c).encode();
            (forged.encode(), tampered, unopened)
        };
        let id = |b: &[u8]| *blake3::hash(b).as_bytes();
        let refused = |ana: &Person, b: &[u8]| {
            assert!(!ana.core.has(&g, &id(b)), "it counts as held");
            ana.core.has_or_refused(&g, &id(b))
        };
        // few, taken one by one
        ana.takes(&g, &[forged.clone(), tampered.clone(), unopened.clone()]);
        assert!(refused(&ana, &forged) && refused(&ana, &tampered));
        assert!(ana.core.has(&g, &id(&unopened)), "it may open yet");
        ana.takes(&g, std::slice::from_ref(&real));
        assert!(ana.said(&g).contains(&"hello".to_owned()));
        // many, judged at once
        let many: Vec<Vec<u8>> = (0..20u8)
            .map(|n| {
                let r = Record::decode(&tampered).unwrap();
                let c = [r.bytes(3).unwrap(), &[n]].concat();
                r.without(&[3]).with(3, c).encode()
            })
            .collect();
        ana.takes(&g, &many);
        assert!(many.iter().all(|b| refused(&ana, b)));
        // offered again, nothing is written
        let size = |ana: &Person| {
            let dir = Holder::dir(&ana.core.paths, &g);
            std::fs::metadata(dir.join("entries.log")).unwrap().len()
        };
        let before = size(&ana);
        ana.takes(&g, &many);
        assert_eq!(size(&ana), before);
        // and it is known again after a restart, by checking again
        let again = Core::load(&ana.core.paths, ana.core.keys.clone()).unwrap();
        assert!(!again.has(&g, &id(&forged)) && again.has_or_refused(&g, &id(&forged)));
        assert!(again.has(&g, &id(&real)) && again.has(&g, &id(&unopened)));
    }

    /// The ids of what failed a check are bounded, the oldest forgotten
    /// first (D346).
    #[test]
    fn only_so_many_failed_ids_are_remembered() {
        let mut f = Failed::default();
        let id = |n: usize| *blake3::hash(&n.to_le_bytes()).as_bytes();
        for n in 0..FAILED_IDS + 3 {
            f.note(id(n));
            f.note(id(n));
        }
        assert_eq!((f.order.len(), f.ids.len()), (FAILED_IDS, FAILED_IDS));
        assert!(!f.ids.contains(&id(2)) && f.ids.contains(&id(3)));
    }

    /// What comes of a log before its first entry is held in memory, and
    /// only so much of it.
    #[test]
    fn what_comes_before_a_logs_start_is_bounded() {
        let (mut ana, bo) = (Person::new(), Person::new());
        let junk = vec![vec![7u8; 60 << 10]; 40];
        for _ in 0..5 {
            assert!(!ana.core.ingest_other(bo.id(), &junk).unwrap());
        }
        let held: usize = ana.core.arriving[&bo.id()].iter().map(Vec::len).sum();
        assert!(held <= cardinal_identity::log::MAX_WAITING_BYTES, "{held}");
        // and his log still starts when it comes
        ana.meets(&bo);
        assert!(ana.core.others.contains_key(&bo.id()));
        assert!(!ana.core.arriving.contains_key(&bo.id()));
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
            // two on average, and very many where the real one is very
            // small
            (0..20_000).find_map(|n| {
                let (space, sealed) = Space::create_with(
                    profile,
                    &ident.log,
                    &ana.core.keys.device.space,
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

    /// `profiles.md#relationship` (D53): a device shows messages in the
    /// order they became valid on it, and keeps that order across a
    /// restart rather than working it out again in log order.
    #[test]
    fn the_order_messages_were_shown_in_outlasts_a_restart() {
        let [mut ana, mut bo] = [Person::new(), Person::new()];
        let (log, id) = (bo.log(), bo.id());
        ana.core.ingest_other(id, &log).unwrap();
        let (log, id) = (ana.log(), ana.id());
        bo.core.ingest_other(id, &log).unwrap();
        let both = [(bo.id(), "Bo".to_owned())];
        loop {
            let g = ana.core.create_group("Garden club", "Ana", &both).unwrap();
            bo.takes(&g, &ana.all_of(&g));
            // Ana's comes first to her device, Bo's written meanwhile
            ana.says(&g, "first, here");
            let mine = *ana.space(&g).heads().first().unwrap();
            let theirs = bo.says(&g, "written meanwhile");
            let their_id = *bo.space(&g).heads().first().unwrap();
            // only where log order puts Bo's first does it show anything
            if their_id > mine {
                continue;
            }
            ana.takes(&g, &[theirs]);
            assert!(ana.space(&g).dag().before(&their_id, &mine));
            assert_eq!(ana.said(&g), ["first, here", "written meanwhile"]);
            ana.restarts();
            assert_eq!(ana.said(&g), ["first, here", "written meanwhile"]);
            break;
        }
    }

    /// D216 (`spaces.md#authors`): a genesis is checked against its
    /// author's listed key as any entry is, once the author's log is held;
    /// until then the space is not opened. Bo is offered Ana's group
    /// before her log reaches him: nothing of it is open, and nothing is
    /// shown, until it does; then it opens, with what came.
    #[test]
    fn a_space_opens_once_its_genesis_authors_log_is_held() {
        let [mut ana, mut bo] = [Person::new(), Person::new()];
        ana.meets(&bo);
        let both = [(bo.id(), "Bo".to_owned())];
        let g = ana.core.create_group("Garden club", "Ana", &both).unwrap();
        ana.says(&g, "hello");
        bo.core.ingest_space(g, &ana.all_of(&g)).unwrap();
        let held = &bo.core.spaces[&g];
        assert!(held.space.is_none(), "opened before Ana's log was held");
        // her log comes: the space opens with what came, and is told as
        // taken late, for the service to do what it does as entries arrive
        bo.meets(&ana);
        assert!(
            bo.core.spaces[&g].space.is_some(),
            "not opened with the log"
        );
        assert_eq!(bo.said(&g), ["hello"]);
        assert!(bo.core.take_late().contains(&g));
    }

    /// An entry can come before the entry of its author's log it cites,
    /// under a key the log lists already: it is stored, and counts for
    /// nothing yet. When the log comes it counts, though nothing arrives in
    /// the space then, and the space is told of as taken late, once, for
    /// the service to do what it does as entries arrive.
    #[test]
    fn what_came_before_the_log_it_cites_is_told_of_when_the_log_comes() {
        let [mut ana, mut bo] = [Person::new(), Person::new()];
        ana.meets(&bo);
        bo.meets(&ana);
        let both = [(bo.id(), "Bo".to_owned())];
        let g = ana.core.create_group("Garden club", "Ana", &both).unwrap();
        let other = ana.core.create_group("Choir", "Ana", &both).unwrap();
        for space in [&g, &other] {
            bo.core.ingest_space(*space, &ana.all_of(space)).unwrap();
        }
        bo.core.take_late();

        let moves_key = |ana: &mut Person| {
            let moved = ana.changes_key();
            let taken = ana.core.ingest_identity(std::slice::from_ref(&moved), None);
            assert!(taken.unwrap().changed);
            moved
        };
        let moved = moves_key(&mut ana);
        ana.says(&g, "hello");
        bo.core.ingest_space(g, &ana.all_of(&g)).unwrap();
        assert!(bo.said(&g).is_empty(), "counted before the log it cites");
        assert!(bo.core.take_late().is_empty());

        assert!(bo.core.ingest_other(ana.id(), &[moved]).unwrap());
        assert_eq!(bo.said(&g), ["hello"]);
        assert_eq!(bo.core.take_late(), [g], "that space, and no other");
        assert!(bo.core.take_late().is_empty(), "told of once");
        // a change of the log on which nothing held rests tells of nothing
        let again = moves_key(&mut ana);
        assert!(bo.core.ingest_other(ana.id(), &[again]).unwrap());
        assert!(bo.core.take_late().is_empty());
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
            use cardinal_space::grant::Endpoint;
            let account = self.core.account_id().unwrap();
            let me = self.core.keys.key();
            // as `cardinal2 host` says it: a host with a mailbox, and a
            // restore point, so it is no device that named itself (D72)
            let ops = account::own_host_ops(
                self.space(&account).state(),
                &me,
                true,
                true,
                &[Endpoint::parse(address).unwrap()],
                true,
            );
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

    /// D107: a person's own host is its device node, and a grant to
    /// itself, as 0.1.29 wrote, is no grant: it names no host, and once
    /// the node says it, writing it again writes nothing.
    #[test]
    fn a_grant_to_itself_is_no_host_and_the_device_node_is() {
        use cardinal_space::grant::{Endpoint, Grant, MAILBOX, STORAGE};
        let mut ana = Person::new();
        let me = ana.core.keys.key();
        let account = ana.core.account_id().unwrap();
        let endpoints = vec![Endpoint::parse("203.0.113.5:7171").unwrap()];
        let to_itself = Grant {
            host: ana.id(),
            served: ana.id(),
            services: vec![MAILBOX, STORAGE],
            quota: None,
            storage_bytes: None,
            retention_days: None,
            endpoints: endpoints.clone(),
            link_key: ana.core.keys.link.public_key().clone(),
        }
        .sign(&ana.core.keys.device.signing)
        .unwrap();
        ana.core
            .write_entry(&account, vec![account::create_host(&to_itself)])
            .unwrap();
        assert!(ana.core.own_hosts().is_empty());
        assert!(ana.core.mailboxes().is_empty());
        ana.hosts_at("203.0.113.5:7171");
        let now = ana.core.own_hosts();
        assert_eq!(now.len(), 1);
        let (g, device) = &now[0];
        assert_eq!(*device, me);
        assert_eq!(g.endpoints, endpoints);
        assert_eq!(&g.link_key, ana.core.keys.link.public_key());
        assert!(g.services.contains(&MAILBOX) && g.services.contains(&STORAGE));
        assert_eq!(ana.core.mailboxes().len(), 1);
        let again = account::own_host_ops(
            ana.space(&account).state(),
            &me,
            true,
            true,
            &endpoints,
            true,
        );
        assert!(again.is_empty(), "{again:?}");
        // and off: nothing says it is a host any more
        let off = account::own_host_ops(ana.space(&account).state(), &me, false, false, &[], false);
        ana.core.write_entry(&account, off).unwrap();
        assert!(ana.core.own_hosts().is_empty() && ana.core.mailboxes().is_empty());
    }

    /// D161 (`hosts.md#a-persons-own-host`): a host by the person's act is
    /// a restore point, said by the account setting `restore point ` and
    /// the device's signing key in lower-case hex, value true, written
    /// when it becomes their host and deleted when it stops. A device that
    /// named itself (`outside.rs`) never has one, and only a restore point
    /// serves storage, which is what puts it on the recovery sheet.
    #[test]
    fn a_restore_point_is_an_account_setting_written_and_deleted_with_the_host() {
        use cardinal_encoding::Value;
        use cardinal_space::grant::{Endpoint, STORAGE};
        let mut ana = Person::new();
        let me = ana.core.keys.key();
        let account = ana.core.account_id().unwrap();
        let name = format!("restore point {}", hex::encode(me));
        let setting = |ana: &Person| -> Option<Value> {
            let st = ana.space(&account).state();
            let all = account::settings(st);
            all.into_iter().find(|(n, _)| *n == name).map(|(_, v)| v)
        };
        // named itself: a host, and no restore point
        let at = [Endpoint::parse("203.0.113.5:7171").unwrap()];
        let st = ana.space(&account).state();
        let named = account::own_host_ops(st, &me, true, true, &at, false);
        ana.core.write_entry(&account, named).unwrap();
        assert_eq!(setting(&ana), None);
        let hosts = ana.core.own_hosts();
        assert!(hosts.len() == 1 && !hosts[0].0.services.contains(&STORAGE));
        // made a host by the person: a restore point
        let st = ana.space(&account).state();
        let made = account::own_host_ops(st, &me, true, true, &at, true);
        ana.core.write_entry(&account, made).unwrap();
        assert_eq!(setting(&ana), Some(Value::from(true)));
        assert!(ana.core.own_hosts()[0].0.services.contains(&STORAGE));
        // stops being one: deleted
        let st = ana.space(&account).state();
        let off = account::own_host_ops(st, &me, false, false, &[], false);
        ana.core.write_entry(&account, off).unwrap();
        assert_eq!(setting(&ana), None);
        assert!(ana.core.own_hosts().is_empty());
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

    /// `hosts.md#telling-others-where-to-reach-you`, D166: software names
    /// a person's hosts unasked only in a relationship. In a group it
    /// asks first, among contacts too: whoever joins later reads the list.
    /// The answer is the person's, the list is where it is kept, and no
    /// device goes against it: an empty list stays empty until they say
    /// otherwise.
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
        // list was never set. Among contacts too, nothing is set unasked
        // in a group (D166): with no host there is nothing to ask.
        ana.knows(&bo, "Bo");
        ana.knows(&cy, "Cy");
        let t = ana.core.telling(&g);
        assert!(t.joined && !t.set && !t.sets_unasked() && !t.ask());
        assert!(!t.joins_sharing(None));
        // With a host she is asked, in the group's settings.
        ana.hosts_at("203.0.113.7:7171");
        let t = ana.core.telling(&g);
        assert!(t.who.is_empty() && t.ask() && !t.sets_unasked());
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

    /// D68, D75, D166 (`hosts.md#telling-others-where-to-reach-you`). In a
    /// relationship a host names itself wherever the person has not said
    /// no: to a list never set, or emptied with no no recorded, as by
    /// mistake; never in a group, of contacts or not. A no in the account
    /// stops it. Not while the contact is refused.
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
        // Not in a group of contacts (D166): whoever joins it later
        // would read the list. There the person is asked.
        let bo_shown = [(bo.id(), "Bo".to_owned())];
        let g = ana.core.create_group("Choir", "Ana", &bo_shown).unwrap();
        bo.takes(&g, &ana.all_of(&g));
        let t = bo.core.telling(&g);
        assert!(!t.relationship && t.who.is_empty() && t.unnamed == 1);
        assert!(!t.sets_unasked() && t.ask());
        let empty = relationship::set_reach(&bo.id(), &[]);
        bo.core.write_entry(&g, vec![empty]).unwrap();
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
            self.second_device_with(cardinal_identity::Power::Admin)
        }

        /// [`second_device`](Self::second_device), added with `power`.
        fn second_device_with(&mut self, power: cardinal_identity::Power) -> Person {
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
            let request = core.keys.device.request(&self.id(), power).unwrap();
            let added = log
                .add_key(&self.root, &request, ident.enc.first())
                .unwrap();
            // and it lists its space key, as any device added does (D187)
            let listed = log.list_space_key(&core.keys.device).unwrap();
            self.core
                .ingest_identity(&[added.encode(), listed.encode()], None)
                .unwrap();
            let joined = core.ingest_identity(&self.log(), Some(self.id())).unwrap();
            assert!(joined.joined);
            let account = self.core.account_id().unwrap();
            core.ingest_space(account, &self.all_of(&account)).unwrap();
            assert_eq!(core.account_id(), Some(account));
            let root = self.root.clone();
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
        // Among contacts too he is asked (D166), and says yes.
        assert!(bo.core.telling(&g).ask());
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
        // Among contacts too he is asked (D166). He shares in two of the
        // three.
        assert!(bo.core.telling(&g).ask());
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
        // Bo is added. Everyone there is his contact, and he is asked all
        // the same (D166): he says yes.
        let bo_shown = [(bo.id(), "Bo".to_owned())];
        ana.core.add_to_group(&g, &bo_shown).unwrap();
        bo.takes(&g, &ana.all_of(&g));
        let t = bo.core.telling(&g);
        assert!(t.who.is_empty() && t.ask());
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
        // He joins among contacts with no host: an empty list. No answer
        // shares nothing (D166).
        assert!(!bo.core.telling(&g).joins_sharing(None));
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
                    let proof = add_key_proof(&key, &id, Power::Root, None).unwrap();
                    let recovery = next.recovery_key_pair();
                    EntryBuilder::new(id, &[id])
                        .op(IdentityOp::add_key(
                            key.public_key(),
                            cardinal_crypto::Algorithm::Root1,
                            Power::Root,
                            None,
                            Some(proof),
                            Some(recovery.public_key()),
                        ))
                        .op(IdentityOp::remove_key(self.root.fingerprint()))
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
            let signing = &self.core.keys.device.space;
            let (sealed, _) = space
                .rotate(&ident.log, signing, &to, vec![], Some(now_ms()))
                .unwrap();
            sealed.encode()
        }
    }

    /// `identity.md#roots`, and "After the phrase is exposed": the root
    /// replaces itself with a new phrase's, and a fresh encryption key
    /// follows whose recovery wrap the new phrase opens. The old words
    /// are then told as replaced, not as someone else's
    /// (`#contested-identities`, "Answering a theft").
    #[test]
    fn a_root_replaced_with_new_words_takes_a_fresh_key() {
        let mut dee = Person::new();
        let old = dee.root.clone();
        let was = dee.enc();
        let new = cardinal_crypto::RecoveryPhrase::from_entropy(&[50; 32]);
        let written = dee.core.replace_root(&old, &new, None).unwrap();
        assert_eq!(written.len(), 2);
        let ident = dee.core.identity.as_ref().unwrap();
        let st = ident.log.state();
        let key = new.root_signing_key().fingerprint();
        assert_eq!(st.roots.keys().collect::<Vec<_>>(), [&key]);
        assert_ne!(dee.enc(), was);
        let opened = ident.log.open_with_phrase(&new).unwrap();
        assert_eq!(
            opened.public_key(),
            &st.encryption_key.as_ref().unwrap().public
        );
        assert_eq!(crate::recovery::why_not_root(&ident.log, &key), None);
        let why = crate::recovery::why_not_root(&ident.log, &old.fingerprint()).unwrap();
        assert!(why.contains("replaced by new ones"), "{why}");
        let stranger = cardinal_crypto::RecoveryPhrase::from_entropy(&[51; 32]);
        let why =
            crate::recovery::why_not_root(&ident.log, &stranger.root_signing_key().fingerprint());
        assert!(why.unwrap().contains("not your recovery words"));
        // What the device writes next cites the replacement, and counts.
        let account = dee.core.account_id().unwrap();
        let (id, _) = dee.core.write_entry(&account, vec![]).unwrap();
        assert!(dee.space(&account).validity().is_valid(&id));
    }

    /// `identity.md#contested-identities`: the person answers a theft of
    /// their words with a replacement apart from the thief's; with
    /// guardians named, the identity is contested. The person's own
    /// words then say so. Contacts leave it out of new keys, and do not
    /// take a space it offers.
    #[test]
    fn someone_contested_is_left_out_of_new_keys_and_their_offers_wait() {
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
        // Cy names Ana and Bo as guardians.
        let named = [(ana.id(), ana.enc()), (bo.id(), bo.enc())];
        {
            let ident = cy.core.identity.as_mut().unwrap();
            let enc = ident
                .enc
                .first()
                .map(|k| HybridKeyPair::from_secret_bytes(&k.secret_bytes()));
            let e = ident
                .log
                .set_guardians(&cy.root, &named, 2, 0, true, enc.as_ref())
                .unwrap();
            ident.record_own(&e).unwrap();
        }
        // Cy makes a group with Ana and Bo.
        let both = [(ana.id(), "Ana".to_owned()), (bo.id(), "Bo".to_owned())];
        let g = cy.core.create_group("Choir", "Cy", &both).unwrap();
        ana.takes(&g, &cy.all_of(&g));
        bo.takes(&g, &cy.all_of(&g));
        let me = ana.id();
        assert_eq!(
            crate::groups::offered_by_untrusted(&ana.core, &g, &me),
            None
        );
        // And Ana one with Bo and Cy.
        let two = [(bo.id(), "Bo".to_owned()), (cy.id(), "Cy".to_owned())];
        let hers = ana.core.create_group("Garden club", "Ana", &two).unwrap();
        let cy_key = cy.enc();
        assert!(ana.core.spaces[&hers].member_keys.contains(&cy_key));

        // A thief with Cy's words replaces the root; Cy answers apart from it.
        let root = cy.root.clone();
        let theirs = cardinal_crypto::RecoveryPhrase::from_entropy(&[52; 32]);
        cy.core.replace_root(&root, &theirs, None).unwrap();
        let hostile = cy
            .core
            .identity
            .as_ref()
            .unwrap()
            .log
            .replacement_of(&root.fingerprint())
            .unwrap();
        let mine = cardinal_crypto::RecoveryPhrase::from_entropy(&[53; 32]);
        let answer = cy.core.replace_root(&root, &mine, Some(&hostile)).unwrap();
        assert_eq!(answer.len(), 1, "no new key while contested");
        assert_eq!(cy.core.untrusted(&cy.id()), Some(Untrusted::Contested));
        let ident = cy.core.identity.as_ref().unwrap();
        let why = crate::recovery::why_not_root(&ident.log, &mine.root_signing_key().fingerprint());
        assert!(why.unwrap().contains("contested"));

        assert!(ana.core.ingest_other(cy.id(), &cy.log()).unwrap());
        assert_eq!(ana.core.untrusted(&cy.id()), Some(Untrusted::Contested));
        let why = crate::groups::offered_by_untrusted(&ana.core, &g, &me).unwrap();
        assert!(why.contains("contested"), "{why}");
        let h = &ana.core.spaces[&hers];
        assert_eq!(h.member_keys, [bo.enc()]);
        let st = ana
            .core
            .logs
            .iter()
            .find(|st| st.identity == cy.id())
            .unwrap();
        let now = &st.encryption_key.as_ref().unwrap().public;
        assert!(!h.member_keys.contains(now) && !h.member_keys.contains(&cy_key));
        assert_eq!(ana.core.untrusted(&bo.id()), None);

        // Cy replaces their root again while contested: a root replacement
        // goes on, and no encryption key follows. One would not count, and
        // the newest this device holds, the thief's, is not the key in
        // effect, so writing it failed after the replacement was written.
        let again = cardinal_crypto::RecoveryPhrase::from_entropy(&[54; 32]);
        let before = cy.core.identity.as_ref().unwrap().state();
        let key = before.encryption_key.as_ref().unwrap().entry;
        let written = cy
            .core
            .replace_root(&mine.root_signing_key(), &again, None)
            .unwrap();
        assert_eq!(written.len(), 1, "the replacement alone");
        let st = cy.core.identity.as_ref().unwrap().state();
        assert!(st.contested);
        assert!(st
            .roots
            .contains_key(&again.root_signing_key().fingerprint()));
        assert_eq!(st.encryption_key.as_ref().unwrap().entry, key);
    }

    /// `identity.md#contested-identities` (D146, which reverses the reading
    /// of 2026-12-09 that the person's devices keep writing): a contested
    /// identity is a non-member from its cut. What the person's devices
    /// write citing a head past it is held, kept but not applied, on every
    /// device, their own included, and the person is told that it waits.
    /// What a device of theirs that has not heard of the contest writes,
    /// citing a head before the cut, counts. Root entries wait: a device
    /// either side's root adds counts for nothing, and neither does a
    /// root's own signature in a space (`spaces.md#authors`), so the thief
    /// writes nothing as Cy.
    #[test]
    fn a_contested_persons_writes_are_held_on_every_device() {
        use cardinal_identity::{DeviceKeys, Power};
        let (mut ana, _bo, mut cy, g) = a_group_with_a_guarded_member();
        let mut phone = cy.second_device();
        phone.takes(&g, &cy.all_of(&g));
        let account = cy.core.account_id().unwrap();
        // A thief with Cy's words replaces the root, and Cy's device
        // answers apart from it ("Answering a theft").
        let root = cy.root.clone();
        let theirs = cardinal_crypto::RecoveryPhrase::from_entropy(&[52; 32]);
        cy.core.replace_root(&root, &theirs, None).unwrap();
        let ident = cy.core.identity.as_ref().unwrap();
        let hostile = ident.log.replacement_of(&root.fingerprint()).unwrap();
        let thief = cy.log_copy();
        let mine = cardinal_crypto::RecoveryPhrase::from_entropy(&[53; 32]);
        cy.core.replace_root(&root, &mine, Some(&hostile)).unwrap();
        assert_eq!(cy.core.untrusted(&cy.id()), Some(Untrusted::Contested));
        assert!(crate::calls::takes_signals_from(&ana.core, &cy.id()));
        let told = cy.core.writes_wait().unwrap();
        assert!(
            told.contains("contested") && told.contains("waits"),
            "{told}"
        );
        assert_eq!(ana.core.writes_wait(), None);

        // What the device that answered writes now is held, there too.
        let held = |p: &Person, sp: &SpaceId, x: &EntryId| {
            let v = p.space(sp).validity();
            p.space(sp).dag().contains(x) && !v.is_valid(x) && v.held.contains(x)
        };
        let said = cy.says(&g, "still me");
        let in_group = cy.last_entry(&g);
        assert!(held(&cy, &g, &in_group));
        let (in_account, noted) = cy.core.write_entry(&account, vec![]).unwrap();
        assert!(held(&cy, &account, &in_account));
        assert_eq!(cy.said(&g), ["hello", "hi"]);

        // Cy's phone has not heard of it: what it writes cites a head
        // before the cut, and counts, on a contact's device too.
        let early = phone.says(&g, "from the phone");
        let from_phone = phone.last_entry(&g);
        ana.core.ingest_other(cy.id(), &cy.log()).unwrap();
        assert_eq!(ana.core.untrusted(&cy.id()), Some(Untrusted::Contested));
        // nothing Cy's devices send about a space is taken: no ringing;
        // nor, on Cy's own devices, from Cy's others, a thief's among them
        // (D173)
        assert!(!crate::calls::takes_signals_from(&ana.core, &cy.id()));
        assert!(!crate::calls::takes_signals_from(&cy.core, &cy.id()));
        ana.takes(&g, &[early.clone(), said]);
        assert!(ana.space(&g).validity().is_valid(&from_phone));
        assert!(held(&ana, &g, &in_group), "it counted for Ana");
        assert_eq!(ana.said(&g), ["hello", "hi", "from the phone"]);
        cy.takes(&g, &[early]);
        assert!(cy.space(&g).validity().is_valid(&from_phone));

        // Once the phone holds the log, what it writes is held as well,
        // and so is what Cy's other device wrote.
        phone.core.ingest_identity(&cy.log(), None).unwrap();
        assert!(phone.core.writes_wait().is_some());
        phone.takes(&account, &[noted]);
        assert!(held(&phone, &account, &in_account));
        let (later, sent) = phone.core.write_entry(&account, vec![]).unwrap();
        assert!(held(&phone, &account, &later));
        cy.takes(&account, &[sent]);
        assert!(held(&cy, &account, &later));

        // Each side's new root adds a device: both entries wait.
        let (stolen, added) = (DeviceKeys::generate(), DeviceKeys::generate());
        let mut thief = thief;
        let by_thief = thief
            .add_key(
                &theirs.root_signing_key(),
                &stolen.request(&cy.id(), Power::Admin).unwrap(),
                None,
            )
            .unwrap();
        let mut copy = cy.log_copy();
        let by_cy = copy
            .add_key(
                &mine.root_signing_key(),
                &added.request(&cy.id(), Power::Admin).unwrap(),
                None,
            )
            .unwrap();
        let both = [by_thief.encode(), by_cy.encode()];
        cy.core.ingest_identity(&both, None).unwrap();
        let st = cy.core.identity.as_ref().unwrap().state();
        assert!(st.contested);
        for (e, k) in [(&by_thief, &stolen), (&by_cy, &added)] {
            assert!(!st.is_valid(&e.id()), "a root's entry did not wait");
            assert!(st.power(&k.key()).is_none());
        }

        // The thief writes nothing as Cy: not with the device the thief's
        // root added, nor with that root, nor with the device Cy's own new
        // root added, which waits for the guardians as well.
        let mut tried = Vec::new();
        // a root signs no space entry: its Ed25519 half stands for it here
        let root_half = theirs.root_signing_key().material();
        let root_half =
            cardinal_crypto::SigningKey::from_seed(&root_half[48..].try_into().unwrap());
        for (log, key) in [
            (&thief, &stolen.space),
            (&thief, &root_half),
            (&copy, &added.space),
        ] {
            let sp = cy.core.spaces.get_mut(&g).unwrap().space.as_mut().unwrap();
            let c = relationship::conversation(sp).unwrap();
            let op = relationship::create_message(c, "it is me, really");
            let (id, sealed) = sp.write_entry(log, key, vec![op], Some(now_ms())).unwrap();
            assert!(!sp.validity().is_valid(&id), "it counted on Cy's device");
            tried.push((id, sealed.encode()));
        }
        for (id, sealed) in &tried {
            ana.takes(&g, std::slice::from_ref(sealed));
            // a key Cy's log as Ana holds it does not list is not stored
            // (D207); one it lists is stored, and counts for nothing
            assert!(!ana.space(&g).validity().is_valid(id), "it counted for Ana");
        }
        assert_eq!(ana.said(&g), ["hello", "hi", "from the phone"]);
    }

    /// D146: a recovery ends the contest, and what Cy's device wrote while
    /// it was contested, held until then, counts: the recovery kept its
    /// key. On Cy's device and on a contact's.
    #[test]
    fn a_recovery_releases_what_the_kept_keys_wrote() {
        let (mut ana, mut bo, mut cy, g) = a_group_with_a_guarded_member();
        let contested = cy.is_contested();
        let said = cy.says(&g, "still me");
        let in_group = cy.last_entry(&g);
        let (_, shown) = cy.shows(&g, 7);
        assert!(cy.space(&g).validity().held.contains(&in_group));
        assert!(ana.core.ingest_other(cy.id(), &contested).unwrap());
        ana.takes(&g, std::slice::from_ref(&said));
        assert!(!ana.space(&g).validity().is_valid(&in_group));
        assert!(ana.space(&g).validity().held.contains(&in_group));
        assert_eq!(ana.said(&g), ["hello", "hi"]);
        // what is held may count yet, so what it names is live (D340)
        ana.takes(&g, &[shown]);
        assert_eq!(ana.photos(&g), (vec![7], vec![7]));

        let recovered = {
            let (a, b) = (&mut ana, &mut bo);
            cy.is_recovered(&mut [a, b])
        };
        assert_eq!(cy.core.writes_wait(), None);
        assert!(cy.space(&g).validity().is_valid(&in_group));
        assert!(ana.core.ingest_other(cy.id(), &recovered).unwrap());
        assert_eq!(ana.core.untrusted(&cy.id()), None);
        let v = ana.space(&g).validity();
        assert!(v.is_valid(&in_group) && v.held.is_empty());
        // the two held were written on the same heads, in no order
        let mut said = ana.said(&g);
        said[2..].sort();
        assert_eq!(said, ["hello", "hi", "look", "still me"]);
        assert_eq!(ana.photos(&g), (vec![7], vec![]));
    }

    /// D154 amended (`identity.md#contested-identities`): while a person's
    /// own identity is frozen, their devices make no new space and start no
    /// new epoch, and what they already have stays readable; they are told
    /// so with what they write and offer waiting.
    #[test]
    fn a_frozen_person_makes_no_new_space_and_starts_no_new_epoch() {
        let mut p = [Person::new(), Person::new(), Person::new()];
        for i in 0..3 {
            for j in 0..3 {
                if i != j {
                    let (log, id) = (p[j].log(), p[j].id());
                    p[i].core.ingest_other(id, &log).unwrap();
                }
            }
        }
        let [mut ana, bo, mut cy] = p;
        let both = [(bo.id(), "Bo".to_owned()), (cy.id(), "Cy".to_owned())];
        let g = ana.core.create_group("Garden club", "Ana", &both).unwrap();
        cy.takes(&g, &ana.all_of(&g));
        let hello = cy.says(&g, "hello");
        ana.takes(&g, std::slice::from_ref(&hello));

        // Cy's words are used twice, and Cy has no guardians: frozen.
        let root = cy.root.clone();
        let theirs = cardinal_crypto::RecoveryPhrase::from_entropy(&[52; 32]);
        cy.core.replace_root(&root, &theirs, None).unwrap();
        let ident = cy.core.identity.as_ref().unwrap();
        let hostile = ident.log.replacement_of(&root.fingerprint()).unwrap();
        let mine = cardinal_crypto::RecoveryPhrase::from_entropy(&[53; 32]);
        cy.core.replace_root(&root, &mine, Some(&hostile)).unwrap();
        assert_eq!(cy.core.untrusted(&cy.id()), Some(Untrusted::Frozen));
        let told = cy.core.writes_wait().unwrap();
        assert!(told.contains("no new space"), "{told}");

        // No new space: a group, a relationship, an application's.
        let made = cy
            .core
            .create_group("Book club", "Cy", &[(ana.id(), "Ana".into())]);
        assert!(made.is_err());
        assert!(cy.core.create_relationship(&ana.id()).is_err());
        assert!(cy.core.create_app_space([7; 32], Vec::new()).is_err());
        // No new epoch, though one is due: Cy's device learns Bo is frozen
        // too, which would leave Bo out of the next.
        let twice = bo.recovers_twice();
        assert!(cy.core.ingest_other(bo.id(), &twice).unwrap());
        cy.says(&g, "after");
        assert!(!cy.began_an_epoch(&g));
        // What Cy has stays readable.
        assert!(cy.said(&g).contains(&"hello".to_owned()));
    }

    /// D146: a frozen identity is a non-member from its cut for good. What
    /// its devices wrote before the cut stands; what they write citing a
    /// head past it is held, whatever comes after, and the person is told.
    /// The owner of a space it is in is told to succeed the space without
    /// it. A stolen device key that writes with old parents counts until
    /// the person's admin device, whose powers stay, removes it; then
    /// nothing vouches for it, and it is discarded.
    #[test]
    fn a_frozen_member_is_held_for_good_and_the_owner_is_told() {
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
        let mut phone = cy.second_device_with(cardinal_identity::Power::Device);
        phone.takes(&g, &cy.all_of(&g));
        assert!(ana.core.to_succeed_without(&g).is_empty());

        // Cy's words are used twice, and Cy has no guardians: frozen.
        let root = cy.root.clone();
        let theirs = cardinal_crypto::RecoveryPhrase::from_entropy(&[52; 32]);
        cy.core.replace_root(&root, &theirs, None).unwrap();
        let ident = cy.core.identity.as_ref().unwrap();
        let hostile = ident.log.replacement_of(&root.fingerprint()).unwrap();
        let mine = cardinal_crypto::RecoveryPhrase::from_entropy(&[53; 32]);
        cy.core.replace_root(&root, &mine, Some(&hostile)).unwrap();
        assert_eq!(cy.core.untrusted(&cy.id()), Some(Untrusted::Frozen));
        assert!(cy
            .core
            .writes_wait()
            .unwrap()
            .starts_with("Your contacts can no longer trust what comes from you"));
        let after = cy.says(&g, "after");
        let held_id = cy.last_entry(&g);
        let (_, shown) = cy.shows(&g, 7);
        for who in [&mut ana, &mut bo] {
            who.core.ingest_other(cy.id(), &cy.log()).unwrap();
            assert_eq!(who.core.untrusted(&cy.id()), Some(Untrusted::Frozen));
            who.takes(&g, &[after.clone(), shown.clone()]);
            // it never counts again, so nothing of it waits (D340)
            assert_eq!(who.photos(&g), (vec![], vec![]));
            let v = who.space(&g).validity();
            assert!(!v.is_valid(&held_id) && v.held.contains(&held_id));
            assert_eq!(who.said(&g), ["hello"]);
        }
        // Ana owns the group: she is told to move it on without Cy. Bo
        // does not own it.
        assert_eq!(ana.core.to_succeed_without(&g), [cy.id()]);
        assert!(bo.core.to_succeed_without(&g).is_empty());

        // The phone, in a thief's hands, writes as if from before.
        let stolen = phone.says(&g, "as before");
        let stolen_id = phone.last_entry(&g);
        ana.takes(&g, std::slice::from_ref(&stolen));
        assert!(ana.space(&g).validity().is_valid(&stolen_id));
        assert_eq!(ana.said(&g), ["hello", "as before"]);
        // Cy's device removes it, with an admin key from before the cut.
        let phone_key = phone.core.keys.device.key();
        {
            let ident = cy.core.identity.as_mut().unwrap();
            let e = ident
                .log
                .remove_lost_key(&cy.core.keys.device.signing, &phone_key)
                .unwrap();
            ident.record_own(&e).unwrap();
            cy.core.identity_updated();
        }
        let st = cy.core.identity.as_ref().unwrap().state();
        assert!(st.frozen && st.power(&phone_key).is_none());
        ana.core.ingest_other(cy.id(), &cy.log()).unwrap();
        let v = ana.space(&g).validity();
        assert!(!v.is_valid(&stolen_id), "a removed key's work counts");
        // and what is held stays held
        assert!(!v.is_valid(&held_id) && v.held.contains(&held_id));
        assert_eq!(ana.said(&g), ["hello"]);
        assert_eq!(ana.core.to_succeed_without(&g), [cy.id()]);
    }

    /// `identity.md#evaluating-a-log` and `spaces.md#which-entries-are-valid`:
    /// before removing one of the person's devices, what it added is found
    /// to show them: the keys it added, the members it added to spaces,
    /// and its entries in the log that nothing else built on.
    #[test]
    fn what_a_device_added_is_found_before_it_is_removed() {
        let mut p = [Person::new(), Person::new(), Person::new()];
        for i in 0..3 {
            for j in 0..3 {
                if i != j {
                    let (log, id) = (p[j].log(), p[j].id());
                    p[i].core.ingest_other(id, &log).unwrap();
                }
            }
        }
        let [mut ana, bo, cy] = p;
        let g = ana
            .core
            .create_group("Garden club", "Ana", &[(bo.id(), "Bo".to_owned())])
            .unwrap();
        let mut laptop = ana.second_device();
        laptop.takes(&g, &ana.all_of(&g));
        let key = laptop.core.keys.key();
        assert_eq!(ana.core.before_removing(&key), Removal::default());
        // The laptop adds Cy to the group, and a phone to Ana's devices.
        let added = laptop
            .core
            .add_to_group(&g, &[(cy.id(), "Cy".to_owned())])
            .unwrap();
        ana.takes(&g, &[added]);
        let phone = cardinal_identity::DeviceKeys::generate();
        let entry = {
            let ident = laptop.core.identity.as_mut().unwrap();
            let request = phone
                .request(&ident.id(), cardinal_identity::Power::Device)
                .unwrap();
            let e = ident
                .log
                .add_key(&laptop.core.keys.device.signing, &request, None)
                .unwrap();
            ident.record_own(&e).unwrap();
            e
        };
        ana.core.ingest_identity(&[entry.encode()], None).unwrap();
        let shown = ana.core.before_removing(&key);
        assert_eq!(shown.members, [(g, cy.id())]);
        assert_eq!(shown.keys, [phone.key()]);
        assert_eq!(shown.unbuilt_on, [entry.id()]);
        // and `remove-device` says so (interface round of 2026-12-09): the
        // phone it added, which has no name yet, by the start of its key,
        // and Cy in the group, by name
        let (keys, members) = crate::control::removal_shown(&ana.core, &key);
        assert_eq!(keys, Some(vec![account::short_key(&phone.key())]));
        let members = members.unwrap();
        assert_eq!(members.len(), 1);
        assert_eq!(
            (members[0].space, members[0].name.as_str()),
            (g, "Garden club")
        );
        assert_eq!(members[0].members, ["Cy"]);
        // Nothing of Ana's own device's is shown for the laptop's.
        let mine = ana.core.keys.key();
        assert!(ana.core.before_removing(&mine).members.is_empty());
        assert_eq!(
            crate::control::removal_shown(&ana.core, &mine),
            (None, None)
        );
    }

    /// `spaces.md#a-member-who-can-no-longer-be-trusted`: a device that
    /// learns a member is frozen finds whom they added, to be checked,
    /// and whether they own the space: an owner is offered a succession
    /// without them, and where they are the owner nobody is.
    #[test]
    fn a_frozen_members_additions_are_found() {
        let mut p = [Person::new(), Person::new(), Person::new(), Person::new()];
        for i in 0..4 {
            for j in 0..4 {
                if i != j {
                    let (log, id) = (p[j].log(), p[j].id());
                    p[i].core.ingest_other(id, &log).unwrap();
                }
            }
        }
        let [mut ana, bo, mut cy, dee] = p;
        // Ana owns one group with Cy in it; Cy owns another, and adds Dee.
        let mine = ana
            .core
            .create_group("Garden club", "Ana", &[(cy.id(), "Cy".to_owned())])
            .unwrap();
        cy.takes(&mine, &ana.all_of(&mine));
        let theirs = cy
            .core
            .create_group("Choir", "Cy", &[(ana.id(), "Ana".to_owned())])
            .unwrap();
        cy.core
            .add_to_group(&theirs, &[(dee.id(), "Dee".to_owned())])
            .unwrap();
        ana.takes(&theirs, &cy.all_of(&theirs));
        assert!(ana.core.frozen_members(&mine).is_empty());
        assert!(ana.core.frozen_members(&theirs).is_empty());

        assert!(ana
            .core
            .ingest_other(cy.id(), &cy.recovers_twice())
            .unwrap());
        let frozen = |added: Vec<[u8; 32]>, owner: bool| FrozenMember {
            who: cy.id(),
            added,
            owner,
        };
        assert_eq!(ana.core.frozen_members(&mine), [frozen(vec![], false)]);
        assert_eq!(
            ana.core.frozen_members(&theirs),
            [frozen(vec![dee.id()], true)]
        );
        assert_eq!(ana.core.untrusted(&bo.id()), None);
        // `groups` says so of each (interface round of 2026-12-09), typed
        // and by name alike: Cy, frozen, in hers; in his, Cy owns it and
        // added Dee
        let acc = ana.core.account_id().unwrap();
        let ops = ana.core.joining_ops(&theirs, "Choir");
        ana.core.write_entry(&acc, ops).unwrap();
        let listed = crate::groups::list_of(&ana.core);
        let by_name = crate::groups::list_of_by_name(&ana.core);
        let shown = |g: &SpaceId| {
            let x = listed.groups.iter().find(|x| x.group == *g).unwrap();
            let f = x.frozen.clone().unwrap();
            assert_eq!(f.len(), 1);
            let named = by_name["groups"]
                .as_array()
                .unwrap()
                .iter()
                .find(|x| x["group"] == hex::encode(g))
                .unwrap()["frozen"][0]
                .clone();
            assert_eq!(named["name"], f[0].name.as_str());
            assert_eq!(named["owner"], f[0].owner);
            assert_eq!(named["id"], hex::encode(f[0].id));
            f[0].clone()
        };
        let in_mine = shown(&mine);
        assert_eq!(in_mine.id, crate::api::short_id(&cy.id()));
        assert!(!in_mine.owner && in_mine.added.is_empty());
        let in_theirs = shown(&theirs);
        assert!(in_theirs.owner);
        assert_eq!(in_theirs.added.len(), 1);
    }

    /// `contact.md#who-a-person-knows` (D141): two names match once each
    /// is in Unicode NFC and default case folded, so a name written with
    /// another composition, or in another case by full folding, is found.
    #[test]
    fn names_match_after_nfc_and_default_case_folding() {
        assert_eq!(match_key("Zo\u{eb}"), match_key("ZOE\u{308}"));
        assert_eq!(match_key("Stra\u{df}e"), match_key("STRASSE"));
        assert_eq!(
            match_key("\u{3a3}\u{3bf}\u{3c6}\u{3af}\u{3b1}"),
            match_key("\u{3c3}\u{3bf}\u{3c6}\u{3af}\u{3b1}")
        );
        assert_ne!(match_key("Zoe"), match_key("Zo\u{eb}"));
        let mut p = [Person::new(), Person::new(), Person::new()];
        for i in 0..3 {
            for j in 0..3 {
                if i != j {
                    let (log, id) = (p[j].log(), p[j].id());
                    p[i].core.ingest_other(id, &log).unwrap();
                }
            }
        }
        let [mut ana, bo, cy] = p;
        ana.knows(&bo, "Stra\u{df}e");
        assert_eq!(ana.core.same_name(&cy.id(), "STRASSE"), [bo.id()]);
        assert_eq!(ana.core.same_name(&cy.id(), "Strasse "), [bo.id()]);
        ana.knows(&cy, "Zo\u{eb}");
        assert_eq!(ana.core.same_name(&bo.id(), "zoe\u{308}"), [cy.id()]);
    }

    /// `contact.md#who-a-person-knows` (D141): the three sources of a name
    /// are kept apart. A name someone gives themselves is never this
    /// person's petname; each match says where its name comes from; and
    /// the names someone gave themselves before are remembered, with when
    /// and where, across a restart, and matched too.
    #[test]
    fn names_keep_their_sources_and_past_names_are_remembered() {
        let mut p = [Person::new(), Person::new(), Person::new()];
        for i in 0..3 {
            for j in 0..3 {
                if i != j {
                    let (log, id) = (p[j].log(), p[j].id());
                    p[i].core.ingest_other(id, &log).unwrap();
                }
            }
        }
        let [mut ana, bo, mut cy] = p;
        // Bo is Ana's contact with no petname of hers: only the name he
        // gives himself, which her device remembers it heard.
        use cardinal_space::account::Regard;
        let account = ana.core.account_id().unwrap();
        let rel = [8; 32];
        let met = account::Met {
            how: account::MET_THEIR_INVITATION,
            via: Some("QR code".to_owned()),
            ..Default::default()
        };
        let op = account::create_contact_for(
            &bo.id(),
            "",
            Some("Bob"),
            &rel,
            Regard::default(),
            Some(&met),
            None,
        );
        ana.core.write_entry(&account, vec![op]).unwrap();
        let names = ana.core.names_of(&bo.id());
        assert_eq!(names.petname, None);
        assert_eq!(names.self_given.as_deref(), Some("Bob"));
        assert!(names.contact);
        assert_eq!(names.met.as_ref().unwrap().via.as_deref(), Some("QR code"));
        // the contact record alone is no name seen (D164): the device that
        // heard it keeps that, as Ana's did in his invitation
        assert!(ana.core.past_names(&bo.id()).is_empty());
        ana.core.saw_self_name(&bo.id(), "Bob", Heard::Invitation);
        let past = ana.core.past_names(&bo.id());
        assert_eq!(past.len(), 1);
        assert_eq!(
            (past[0].name.as_str(), past[0].heard),
            ("Bob", Heard::Invitation)
        );
        // He calls himself something else later, in a hello.
        ana.core.saw_self_name(&bo.id(), "Robert", Heard::Hello);
        ana.core.saw_self_name(&bo.id(), "Bob", Heard::Hello);
        let past = ana.core.past_names(&bo.id());
        let said: Vec<&str> = past.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(said, ["Bob", "Robert"]);
        assert!(past[0].first_seen_ms <= past[1].first_seen_ms);
        // Cy makes a group with Ana in it, and names Bo "bob" there.
        let g = cy
            .core
            .create_group(
                "Choir",
                "Cy",
                &[(ana.id(), "Ana".to_owned()), (bo.id(), "bob".to_owned())],
            )
            .unwrap();
        ana.takes(&g, &cy.all_of(&g));
        // Someone new who calls themselves "ROBERT" or "Bob" matches Bo,
        // and each match says where its name came from.
        let stranger = [5; 32];
        let robert = ana.core.name_matches(&stranger, "ROBERT");
        assert_eq!(robert.len(), 1);
        assert_eq!(robert[0].identity, bo.id());
        assert!(matches!(&robert[0].source, Source::PastSelfGiven(s) if s.heard == Heard::Hello));
        let bob: Vec<Source> = ana
            .core
            .name_matches(&stranger, "Bob")
            .into_iter()
            .map(|m| m.source)
            .collect();
        assert!(bob.contains(&Source::SelfGiven), "{bob:?}");
        assert!(bob.contains(&Source::Group(g)), "{bob:?}");
        assert!(!bob.contains(&Source::Petname), "{bob:?}");
        assert!(bob.iter().any(|s| matches!(s, Source::PastSelfGiven(_))));
        // Ana's own petname for him is the one name that is hers.
        let node = ana.core.contacts()[0].node;
        let named = account::set_field(node, account::PETNAME, "My brother");
        ana.core.write_entry(&account, vec![named]).unwrap();
        let names = ana.core.names_of(&bo.id());
        assert_eq!(names.petname.as_deref(), Some("My brother"));
        assert_eq!(names.self_given.as_deref(), Some("Bob"));
        assert_eq!(names.groups, [(g, Some("bob".to_owned()))]);
        let mine = ana.core.name_matches(&stranger, "my BROTHER");
        assert_eq!(mine.len(), 1);
        assert_eq!(mine[0].source, Source::Petname);
        // a restart remembers what was seen, as it was
        let paths = Paths::at(ana._dir.path());
        let again = Core::load(&paths, ana.core.keys.clone()).unwrap();
        assert_eq!(again.past_names(&bo.id()), ana.core.past_names(&bo.id()));
        // and nobody's own name is remembered as another's
        ana.core.saw_self_name(&ana.id(), "Ana", Heard::Hello);
        assert!(ana.core.past_names(&ana.id()).is_empty());
        let _ = &mut cy;
    }

    /// `contact.md#who-a-person-knows`, "Past names are remembered": only
    /// what an identity sent itself counts as a past name of theirs. Cy
    /// introduces Bo to Ana, passing on "Bobby" as Bo's own name (field 8)
    /// and calling him "Robert" (field 3): both are kept, each with Cy as
    /// who gave it, and neither is a past name of Bo's. What Bo says in his
    /// own hello is.
    #[test]
    fn a_name_passed_on_is_never_a_past_name() {
        let (mut ana, bo, mut cy) = (Person::new(), Person::new(), Person::new());
        ana.meets(&cy);
        ana.meets(&bo);
        cy.meets(&ana);
        cy.meets(&bo);
        let (a, b, c) = (ana.id(), bo.id(), cy.id());
        let genesis = cy.genesis(Profile::RELATIONSHIP, &[(c, WRITER), (a, WRITER)], &ana);
        let rel = ana.core.accept_relationship(&genesis, &c).unwrap();
        cy.takes(&rel, &[genesis]);
        let op = relationship::create_introduction(
            &c,
            &b,
            Some("Robert"),
            Some("Bobby"),
            None,
            None,
            None,
        );
        let (_, entry) = cy.core.write_entry(&rel, vec![op]).unwrap();
        ana.takes(&rel, &[entry]);

        let names = ana.core.names_of(&b);
        assert_eq!(names.passed_on, [(c, "Bobby".to_owned())]);
        assert_eq!(names.introduced_as, [(c, "Robert".to_owned())]);
        assert!(names.past_self_given.is_empty(), "{names:?}");
        assert!(ana.core.past_names(&b).is_empty());
        let stranger = [5; 32];
        let bobby = ana.core.name_matches(&stranger, "BOBBY");
        let sources: Vec<&Source> = bobby.iter().map(|m| &m.source).collect();
        assert_eq!(sources, [&Source::PassedOn(c)]);
        // a restart finds none either
        ana.restarts();
        assert!(ana.core.past_names(&b).is_empty());

        // Bo's own hello is his, and is remembered.
        ana.core.saw_self_name(&b, "Bob", Heard::Hello);
        let past: Vec<String> = ana
            .core
            .past_names(&b)
            .into_iter()
            .map(|s| s.name)
            .collect();
        assert_eq!(past, ["Bob"]);
        let bobby = ana.core.name_matches(&stranger, "bobby");
        assert!(bobby
            .iter()
            .all(|m| !matches!(m.source, Source::PastSelfGiven(_))));
    }

    /// `contact.md#who-a-person-knows`: someone this person refuses who is
    /// in a space with them is found in any space, where no host is
    /// named too; and a name another remembered identity has is found.
    /// D179 #4: someone the person refuses, added to a group with them, is
    /// noted, naming nobody, until the person has seen it
    /// (`group-refused-seen`); someone refused who was there already is
    /// not "added".
    #[test]
    fn someone_refused_added_to_a_group_is_noted_until_seen() {
        let mut p = [Person::new(), Person::new(), Person::new()];
        for i in 0..3 {
            for j in 0..3 {
                if i != j {
                    let (log, id) = (p[j].log(), p[j].id());
                    p[i].core.ingest_other(id, &log).unwrap();
                }
            }
        }
        let [mut ana, bo, mut cy] = p;
        ana.knows(&bo, "Bo");
        ana.knows(&cy, "Cy");
        cy.knows(&bo, "Bo");
        let g = cy
            .core
            .create_group("Choir", "Cy", &[(ana.id(), "Ana".to_owned())])
            .unwrap();
        ana.takes(&g, &cy.all_of(&g));
        assert!(!ana.core.note_refused_added(&g), "what was there");
        let account = ana.core.account_id().unwrap();
        let node = ana
            .core
            .contacts()
            .into_iter()
            .find(|c| c.identity == bo.id())
            .unwrap()
            .node;
        let refuse = account::set_field(node, account::REFUSED, true);
        ana.core.write_entry(&account, vec![refuse]).unwrap();
        assert!(!ana.core.note_refused_added(&g));
        let ops = ana.core.joining_ops(&g, "Choir");
        ana.core.write_entry(&account, ops).unwrap();
        let shown = |a: &Person| {
            let listed = crate::groups::list_of(&a.core);
            listed
                .groups
                .iter()
                .find(|x| x.group == g)
                .unwrap()
                .refused_added
        };
        assert_eq!(shown(&ana), None);
        // Cy adds Bo
        let bo_shown = [(bo.id(), "Bo".to_owned())];
        cy.core.add_to_group(&g, &bo_shown).unwrap();
        ana.takes(&g, &cy.all_of(&g));
        assert!(ana.core.note_refused_added(&g));
        assert!(shown(&ana).is_some());
        assert!(!ana.core.note_refused_added(&g), "once");
        ana.core.refused_seen(&g);
        assert_eq!(shown(&ana), None);
    }

    #[test]
    fn a_refused_member_and_a_name_twice_are_found() {
        let mut p = [Person::new(), Person::new(), Person::new()];
        for i in 0..3 {
            for j in 0..3 {
                if i != j {
                    let (log, id) = (p[j].log(), p[j].id());
                    p[i].core.ingest_other(id, &log).unwrap();
                }
            }
        }
        let [mut ana, bo, mut cy] = p;
        ana.knows(&bo, "Bo");
        ana.knows(&cy, "Cy");
        // Cy makes a group with Ana in it, naming Bo there "Cy" too.
        let g = cy
            .core
            .create_group(
                "Choir",
                "Cy",
                &[(ana.id(), "Ana".to_owned()), (bo.id(), " cy ".to_owned())],
            )
            .unwrap();
        ana.takes(&g, &cy.all_of(&g));
        assert!(ana.core.refused_in(&g).is_empty());
        assert_eq!(ana.core.same_name(&cy.id(), "Cy"), [bo.id()]);
        assert_eq!(ana.core.same_name(&bo.id(), "CY"), [cy.id()]);
        assert!(ana.core.same_name(&bo.id(), "Bo").is_empty());
        assert!(ana.core.same_name(&bo.id(), "").is_empty());
        // Ana refuses Bo: no host is named anywhere, and still he is found.
        let account = ana.core.account_id().unwrap();
        let node = ana
            .core
            .contacts()
            .into_iter()
            .find(|c| c.identity == bo.id())
            .unwrap()
            .node;
        let refuse = account::set_field(node, account::REFUSED, true);
        ana.core.write_entry(&account, vec![refuse]).unwrap();
        assert_eq!(ana.core.refused_in(&g), [bo.id()]);
        // `groups` counts him there, and names nobody (interface round of
        // 2026-12-09), once Ana has joined it
        let ops = ana.core.joining_ops(&g, "Choir");
        ana.core.write_entry(&account, ops).unwrap();
        let listed = crate::groups::list_of(&ana.core);
        let x = listed.groups.iter().find(|x| x.group == g).unwrap();
        assert_eq!(x.refused, Some(1));
        let by_name = crate::groups::list_of_by_name(&ana.core);
        assert_eq!(by_name["groups"][0]["refused"], 1);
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

    impl Person {
        /// This person names `guardians`, all of whom must agree.
        fn names_guardians(&mut self, guardians: &[&Person]) {
            let named: Vec<([u8; 32], HybridPublicKey)> =
                guardians.iter().map(|g| (g.id(), g.enc())).collect();
            let ident = self.core.identity.as_mut().unwrap();
            let enc = ident
                .enc
                .first()
                .map(|k| HybridKeyPair::from_secret_bytes(&k.secret_bytes()));
            let n = named.len() as u64;
            let e = ident
                .log
                .set_guardians(&self.root, &named, n, 0, true, enc.as_ref())
                .unwrap();
            ident.record_own(&e).unwrap();
            self.core.identity_updated();
        }

        /// A thief with this person's words replaces the root, and the
        /// person answers apart from it: with guardians named, the identity
        /// is contested (`identity.md#contested-identities`). Returns the
        /// log for the others' copies.
        fn is_contested(&mut self) -> Vec<Vec<u8>> {
            let root = self.root.clone();
            let theirs = cardinal_crypto::RecoveryPhrase::from_entropy(&[52; 32]);
            self.core.replace_root(&root, &theirs, None).unwrap();
            let ident = self.core.identity.as_ref().unwrap();
            let hostile = ident.log.replacement_of(&root.fingerprint()).unwrap();
            let mine = cardinal_crypto::RecoveryPhrase::from_entropy(&[53; 32]);
            self.core
                .replace_root(&root, &mine, Some(&hostile))
                .unwrap();
            assert_eq!(self.core.untrusted(&self.id()), Some(Untrusted::Contested));
            self.log()
        }

        /// This person's guardians recover the identity, keeping this
        /// device, and the device then moves it to a fresh encryption key:
        /// the contest ends (`identity.md#what-a-recovery-does`). Returns
        /// what the others' copies take: this log, and the guardians'.
        fn is_recovered(&mut self, guardians: &mut [&mut Person]) -> Vec<Vec<u8>> {
            let me = self.core.keys.device.key();
            let link = self.core.keys.device.link.public_key().clone();
            let (policy, rec) = {
                let log = &self.core.identity.as_ref().unwrap().log;
                let policy = log.current_policy().unwrap();
                let phrase = cardinal_crypto::RecoveryPhrase::from_entropy(&[54; 32]);
                let rec = log
                    .recover_entry(
                        &log.recovery_parents(),
                        &phrase.root_signing_key(),
                        &[me],
                        &link,
                        policy.entry,
                        phrase.recovery_key_pair().public_key(),
                    )
                    .unwrap();
                (policy, rec)
            };
            let mut theirs = Vec::new();
            for g in guardians.iter_mut() {
                let log = &self.core.identity.as_ref().unwrap().log;
                let r =
                    log.guardian_record(&policy, &g.id(), &g.core.identity.as_ref().unwrap().enc);
                let r = r.unwrap();
                let op = cardinal_identity::IdentityOp::confirm(rec.id(), r.position, r.salt, None);
                let gi = g.core.identity.as_mut().unwrap();
                let e = gi.log.append(&g.root, vec![op]).unwrap();
                gi.record_own(&e).unwrap();
                g.core.identity_updated();
                theirs.extend(g.log());
            }
            let mut all = vec![rec.encode()];
            all.extend(theirs);
            self.core.ingest_identity(&all, None).unwrap();
            let st = self.core.identity.as_ref().unwrap().state();
            assert!(
                !st.contested && st.in_effect.contains(&rec.id()),
                "recovered"
            );
            // the fresh key, written by this device on a copy of the log
            let mut copy = self.log_copy();
            for b in &all {
                let _ = copy.insert_any(IdentityEntry::decode(b).unwrap());
            }
            let ident = self.core.identity.as_ref().unwrap();
            let fresh = copy
                .set_encryption_key(
                    &self.core.keys.device.signing,
                    &HybridKeyPair::generate(),
                    &ident.enc,
                )
                .unwrap()
                .encode();
            all.push(fresh.clone());
            self.core.ingest_identity(&[fresh], None).unwrap();
            let mut out = self.log();
            out.extend(all);
            out
        }

        /// Whether this person can open the entry `id` of `space` has.
        fn opens(&mut self, space: &SpaceId, from: &Person, id: &EntryId) -> bool {
            self.takes(space, &from.all_of(space));
            self.space(space).dag().contains(id)
        }

        /// The last entry this person wrote in `space`.
        fn last_entry(&self, space: &SpaceId) -> EntryId {
            let sp = self.space(space);
            let mut order = sp.dag().log_order().iter().rev();
            *order
                .find(|x| sp.entry(x).is_some_and(|e| e.author() == self.id()))
                .unwrap()
        }
    }

    /// Three people who know each other; Cy names Ana and Bo as guardians,
    /// and Ana makes a group of the three.
    fn a_group_with_a_guarded_member() -> (Person, Person, Person, SpaceId) {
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
        cy.names_guardians(&[&ana, &bo]);
        for who in [&mut ana, &mut bo] {
            who.core.ingest_other(cy.id(), &cy.log()).unwrap();
        }
        let both = [(bo.id(), "Bo".to_owned()), (cy.id(), "Cy".to_owned())];
        let g = ana.core.create_group("Garden club", "Ana", &both).unwrap();
        bo.takes(&g, &ana.all_of(&g));
        cy.takes(&g, &ana.all_of(&g));
        let hello = cy.says(&g, "hello");
        ana.takes(&g, std::slice::from_ref(&hello));
        bo.takes(&g, std::slice::from_ref(&hello));
        let hi = bo.says(&g, "hi");
        ana.takes(&g, std::slice::from_ref(&hi));
        cy.takes(&g, std::slice::from_ref(&hi));
        (ana, bo, cy, g)
    }

    /// `spaces.md#a-contest` (D138): a writer that learns a member is
    /// contested starts a new epoch at once, leaving them out. Two who
    /// learn of it at the same time each start one, and stop there: each
    /// one's reaches the other with the contest already known.
    #[test]
    fn a_contest_starts_an_epoch_at_once_and_no_stampede() {
        let (mut ana, mut bo, mut cy, g) = a_group_with_a_guarded_member();
        let contested = cy.is_contested();
        // Cy's own device does not leave Cy out.
        assert!(cy.core.contests().is_empty());
        assert!(cy.core.rotate_if_due(&g).unwrap().is_none());
        // Both learn of it before either's new epoch reaches the other.
        assert!(ana.core.ingest_other(cy.id(), &contested).unwrap());
        assert!(bo.core.ingest_other(cy.id(), &contested).unwrap());
        // Ana started the current epoch herself: nobody to ask.
        let mine = ana.core.contests();
        assert_eq!(mine.len(), 1);
        assert_eq!(mine[0].1.who, [cy.id()]);
        assert_eq!(mine[0].1.ask, None);
        assert!(ana.core.rotate_if_due(&g).unwrap().is_some(), "at once");
        let hers = ana.last_entry(&g);
        assert!(ana.space(&g).entry(&hers).unwrap().starts_epoch());
        // Bo's current epoch is Ana's: he asks her device first. Hers
        // says the same, so he rotates too.
        let his = bo.core.contests();
        let ana_device = ana.core.keys.device.key();
        assert_eq!(his[0].1.ask, Some((ana_device, ana.id())));
        assert!(bo.core.contests().is_empty(), "asked once");
        bo.core.ingest_other(cy.id(), &contested).unwrap();
        bo.core.asked_of_contest(&g);
        assert!(bo.core.rotate_if_due(&g).unwrap().is_some());
        let bos = bo.last_entry(&g);
        // Each takes the other's: neither starts another.
        let (a_all, b_all) = (ana.all_of(&g), bo.all_of(&g));
        ana.takes(&g, &b_all);
        bo.takes(&g, &a_all);
        for who in [&mut ana, &mut bo] {
            assert!(who.core.contests().is_empty());
            assert!(who.core.rotate_if_due(&g).unwrap().is_none());
            who.says(&g, "just us");
            assert!(!who.began_an_epoch(&g));
        }
        // and Cy opened neither
        assert!(!cy.opens(&g, &ana, &hers));
        assert!(!cy.opens(&g, &bo, &bos));
    }

    /// `spaces.md#a-contest` (D138), no chase: Ana learns of the contest
    /// and rotates Cy out, then of the recovery that ends it, and the new
    /// key brings Cy back in. Bo hears nothing of Cy's log until a copy
    /// carried by hand shows him the contest alone. The epoch he holds is
    /// Ana's, so he asks her device first, learns of the end, and leaves
    /// nobody out.
    #[test]
    fn a_reinstatement_reaching_one_device_first_rotates_no_one_out_again() {
        let (mut ana, mut bo, mut cy, g) = a_group_with_a_guarded_member();
        let contested = cy.is_contested();
        assert!(ana.core.ingest_other(cy.id(), &contested).unwrap());
        assert!(ana.core.rotate_if_due(&g).unwrap().is_some());
        let out = ana.last_entry(&g);
        assert!(!cy.opens(&g, &ana, &out));
        // The guardians end the contest; Cy's device takes a fresh key.
        let recovered = {
            let (a, b) = (&mut ana, &mut bo);
            cy.is_recovered(&mut [a, b])
        };
        assert!(ana.core.ingest_other(cy.id(), &recovered).unwrap());
        assert_eq!(ana.core.untrusted(&cy.id()), None);
        assert!(ana.core.contests().is_empty());
        // A new key calls for a new epoch: Cy is in it.
        ana.says(&g, "welcome back");
        assert!(ana.began_an_epoch(&g));
        let back = ana.last_entry(&g);
        assert!(cy.opens(&g, &ana, &back));

        // Bo takes the space, and only then the contest, by hand.
        bo.takes(&g, &ana.all_of(&g));
        bo.core.ingest_other(cy.id(), &contested).unwrap();
        assert_eq!(bo.core.untrusted(&cy.id()), Some(Untrusted::Contested));
        let his = bo.core.contests();
        let ana_device = ana.core.keys.device.key();
        assert_eq!(his.len(), 1);
        assert_eq!(his[0].1.ask, Some((ana_device, ana.id())));
        // Her device answers with what it holds of Cy's log.
        let theirs = ana.core.others[&cy.id()].log.entries().map(|e| e.encode());
        let theirs: Vec<Vec<u8>> = theirs.chain(ana.log()).chain(bo.log()).collect();
        bo.core.ingest_other(cy.id(), &theirs).unwrap();
        bo.core.asked_of_contest(&g);
        assert_eq!(bo.core.untrusted(&cy.id()), None);
        assert!(bo.core.contests().is_empty());
        // Whatever Bo starts now, Cy reads it.
        bo.core.rotate_if_due(&g).unwrap();
        bo.says(&g, "hello again");
        let his = bo.last_entry(&g);
        assert!(cy.opens(&g, &bo, &his), "Cy was rotated out again");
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
        /// Every encryption key this person's device holds: what a phone
        /// they lose now goes on holding.
        fn keys_on_the_phone(&self) -> Vec<HybridKeyPair> {
            let enc = &self.core.identity.as_ref().unwrap().enc;
            let copy = |k: &HybridKeyPair| HybridKeyPair::from_secret_bytes(&k.secret_bytes());
            enc.iter().map(copy).collect()
        }

        /// This person removes a lost phone: their key moves on.
        fn removes_the_phone(&mut self) {
            let moved = [self.changes_key()];
            assert!(self.core.ingest_identity(&moved, None).unwrap().changed);
        }

        /// Whether whoever holds the keys `phone`, given everything this
        /// device holds of the space, reads the last thing it wrote there.
        fn last_is_read_with(&self, space: &SpaceId, phone: &[HybridKeyPair]) -> bool {
            let all: Vec<SealedEntry> = self
                .all_of(space)
                .iter()
                .map(|b| SealedEntry::decode(b).unwrap())
                .collect();
            let refs: Vec<&HybridKeyPair> = phone.iter().collect();
            let ring = Space::keys_in(&all, &refs);
            let last = self.space(space).sealed(&self.last_entry(space)).unwrap();
            ring.get(&last.epoch()).is_some()
        }
    }

    /// D354 (`spaces.md#a-key-its-writer-had-not-heard-was-replaced`): Ana
    /// knows that Cy lost a phone. Bo has not heard, and starts an epoch
    /// for a reason of his own, wrapped for the key the lost phone holds. It
    /// reaches Ana when she knows Cy's new key already. Its entry says
    /// which key Bo knew, so she starts another before she writes, once,
    /// and it ends there.
    #[test]
    fn an_epoch_by_one_who_had_not_heard_of_a_loss_is_answered() {
        let (mut ana, mut bo, mut cy, g) = a_group_with_a_guarded_member();
        let phone = cy.keys_on_the_phone();
        cy.removes_the_phone();
        ana.core.ingest_other(cy.id(), &cy.log()).unwrap();
        // Bo's own key changes, and he has not heard of Cy's.
        bo.removes_the_phone();
        ana.core.ingest_other(bo.id(), &bo.log()).unwrap();
        bo.says(&g, "from bo");
        assert!(bo.began_an_epoch(&g));
        assert!(bo.last_is_read_with(&g, &phone), "he had not heard");
        ana.takes(&g, &bo.all_of(&g));
        // what she learned from the entry is kept over a start
        ana.restarts();
        ana.says(&g, "from ana");
        assert!(ana.began_an_epoch(&g));
        assert!(
            !ana.last_is_read_with(&g, &phone),
            "the lost phone reads it"
        );
        ana.says(&g, "one is enough");
        assert!(!ana.began_an_epoch(&g));
        // It reaches Bo before he hears of Cy's loss, and he starts none,
        // then or once he hears: hers was for the key Cy has now.
        bo.takes(&g, &ana.all_of(&g));
        bo.says(&g, "what of it");
        assert!(!bo.began_an_epoch(&g));
        bo.core.ingest_other(cy.id(), &cy.log()).unwrap();
        bo.says(&g, "so that was it");
        assert!(!bo.began_an_epoch(&g), "hers named the key Cy has now");
        // and Cy reads all of it
        cy.takes(&g, &bo.all_of(&g));
        let last = bo.last_entry(&g);
        assert!(cy.space(&g).dag().contains(&last));
    }

    /// The same of someone added: Bo adds Dee with the key a phone she has
    /// lost holds. The entry says so, and Ana, who knows, starts an epoch.
    #[test]
    fn someone_added_with_a_key_they_replaced_calls_for_an_epoch() {
        let mut p = [Person::new(), Person::new(), Person::new()];
        for i in 0..3 {
            for j in 0..3 {
                if i != j {
                    let (log, id) = (p[j].log(), p[j].id());
                    p[i].core.ingest_other(id, &log).unwrap();
                }
            }
        }
        let [mut ana, mut bo, mut dee] = p;
        let with = [(bo.id(), "Bo".to_owned())];
        let g = ana.core.create_group("Garden club", "Ana", &with).unwrap();
        ana.core
            .write_entry(&g, vec![SpaceOp::add_member(bo.id(), ADMIN)])
            .unwrap();
        bo.takes(&g, &ana.all_of(&g));
        let phone = dee.keys_on_the_phone();
        dee.removes_the_phone();
        ana.core.ingest_other(dee.id(), &dee.log()).unwrap();
        let add = [(dee.id(), "Dee".to_owned())];
        bo.core.add_to_group(&g, &add).unwrap();
        assert!(!bo.began_an_epoch(&g), "it gives the epoch there is");
        assert!(bo.last_is_read_with(&g, &phone), "he had not heard");
        ana.takes(&g, &bo.all_of(&g));
        ana.says(&g, "welcome");
        assert!(ana.began_an_epoch(&g));
        assert!(!ana.last_is_read_with(&g, &phone));
    }

    /// `spaces.md#the-keys-a-writer-knew`: the entry that starts an epoch
    /// lists the keys of those it leaves out too, so that it does not show
    /// whom it left out.
    #[test]
    fn the_keys_an_epoch_knew_do_not_show_whom_it_left_out() {
        let (mut ana, _bo, mut cy, g) = a_group_with_a_guarded_member();
        let contested = cy.is_contested();
        assert!(ana.core.ingest_other(cy.id(), &contested).unwrap());
        assert!(ana.core.rotate_if_due(&g).unwrap().is_some());
        let last = ana.last_entry(&g);
        let sp = ana.space(&g);
        let wraps = sp.sealed(&last).unwrap().wraps().unwrap().len();
        let listed = sp.entry(&last).unwrap().member_keys().unwrap();
        assert_eq!((wraps, listed.len()), (2, 3));
        let st = ana.core.others[&cy.id()].log.state();
        let key = &st.encryption_key.as_ref().unwrap().public;
        assert!(listed.contains(&key_mark(key)));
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
            let entry = log.set_encryption_key(signing, &new, &ident.enc).unwrap();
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

    /// What one changed key costs (`spaces.md#when-to-rotate`): one epoch,
    /// where it reaches each device before it starts one itself, since its
    /// entry says which keys its writer knew (D354). Before, it was one from
    /// every device that heard of the key after the epoch. A measurement, run with
    /// `cargo test -p cardinald --lib what_one_changed_key -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn what_one_changed_key_costs_in_epochs() {
        let (epochs, wraps) = epochs_after_a_key_change(Order::HeardFirst);
        eprintln!("MEASURE heard first: {epochs} epochs, {wraps} wraps");
        assert_eq!(epochs, 1);
        let (epochs, wraps) = epochs_after_a_key_change(Order::EpochFirst);
        eprintln!("MEASURE epoch first: {epochs} epochs, {wraps} wraps");
        assert_eq!(epochs, 1);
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

    /// As a test: one epoch, whether every device hears of the key before
    /// the new epoch reaches it, or only after.
    #[test]
    fn one_changed_key_costs_one_epoch_in_either_order() {
        assert_eq!(epochs_after_a_key_change(Order::HeardFirst).0, 1);
        assert_eq!(epochs_after_a_key_change(Order::EpochFirst).0, 1);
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
        // Bo's old key. It starts again, and then hears of Bo's new key.
        // By its own account that is since the epoch reached it; the
        // epoch's entry says that Ana knew it, so it starts none (D354).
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
        assert!(!cy.began_an_epoch(&g), "Ana's was for the new key");
        let fourth = cy.says(&g, "and no more");
        assert!(!cy.began_an_epoch(&g));

        // Nothing changed for Ana either.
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

    /// P8 (`spaces.md#when-to-rotate`), and round 1220d. A device starts an
    /// epoch only once it holds the identity log of every member it is to
    /// be wrapped for: one due while a member's log is not here waits, and
    /// the write with it, and then it is wrapped for them too. (P8 had it
    /// started without them, and the first key held for them counted as a
    /// change, so the next write started another; until that write, which
    /// might never come, they were locked out, and nothing answers that.)
    #[test]
    fn a_member_whose_log_has_not_come_is_waited_for() {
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
        // An epoch comes due on Bo's device, and it waits for Cy's log.
        let moved = bo.changes_key();
        assert!(
            bo.core
                .ingest_identity(std::slice::from_ref(&moved), None)
                .unwrap()
                .changed
        );
        cy.core.ingest_other(bo.id(), &[moved]).unwrap();
        let c = relationship::conversation(bo.space(&g)).unwrap();
        let said = relationship::create_message(c, "hello");
        let waits = bo.core.write_entry(&g, vec![said]).unwrap_err();
        assert!(waits.downcast_ref::<WaitsForLogs>().is_some(), "{waits:#}");
        assert_eq!(bo.space(&g).current_epoch(), first);
        // Cy's log reaches Bo's device, and the epoch it starts is Cy's too.
        bo.meets(&cy);
        let second = bo.says_reach(&g, false);
        assert!(bo.began_an_epoch(&g));
        cy.takes(&g, &[second]);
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
        let lost = dee.core.keys.device.key();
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
        let a = ana.id();
        let of = |known: &dyn Fn(&[u8; 32]) -> bool, on_demand| {
            let sp = bo.space(&g);
            let all =
                crate::fetch::wanted_of_group(sp, "Groups/Garden club", known, on_demand, &|_| {
                    false
                });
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
        // what 0.1.12 left (no marker), a marker of format 1, which no
        // version wrote, what 0.1.13 to 0.1.31 wrote (before the fresh
        // start, D116), and what a later version would
        for marker in [None, Some("1\n"), Some("2\n"), Some("4\n")] {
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

    /// What `cardinal2 free-space --unnamed` marks from: every blob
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
        let end = vec![SpaceOp::succeed_naming([7; 32], &[], [0; 32])];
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

    /// Round 1220d: someone added to a group under its current epoch was
    /// given that epoch by their `add_member`, and their first write starts
    /// none. Bo, added by Ana, does not hold Cy's identity log yet, as a
    /// member added a moment ago often does not: an epoch he started now
    /// would leave Cy out of it, for good.
    #[test]
    fn someone_added_starts_no_epoch_with_their_first_write() {
        let [mut ana, mut bo, mut cy] = [Person::new(), Person::new(), Person::new()];
        ana.meets(&bo);
        ana.meets(&cy);
        bo.meets(&ana);
        cy.meets(&ana);
        cy.meets(&bo);
        let g = ana
            .core
            .create_group("Boats", "Ana", &[(cy.id(), "Cy".to_owned())])
            .unwrap();
        ana.core
            .add_to_group(&g, &[(bo.id(), "Bo".to_owned())])
            .unwrap();
        bo.takes(&g, &ana.all_of(&g));
        assert!(
            !bo.core.spaces[&g].lacking.is_empty(),
            "Cy's log is not here"
        );
        let hello = bo.says(&g, "hello");
        assert!(!bo.began_an_epoch(&g));
        cy.takes(&g, &ana.all_of(&g));
        cy.takes(&g, &[hello]);
        assert_eq!(cy.said(&g), ["hello"]);
    }

    /// Round 1220d: a writer starts no epoch that would leave out a member
    /// whose identity log it does not hold: the write waits, saying so,
    /// and is written once the log is here, wrapped for them too. Dee
    /// leaves Ana's group, so Bo's next write must start an epoch; he does
    /// not hold Cy's log, and Cy, who has written nothing, is no author he
    /// needs it for.
    #[test]
    fn no_epoch_is_started_without_a_member_s_log() {
        let [mut ana, mut bo, mut cy, mut dee] =
            [Person::new(), Person::new(), Person::new(), Person::new()];
        for p in [&mut bo, &mut cy, &mut dee] {
            p.meets(&ana);
        }
        ana.meets(&bo);
        ana.meets(&cy);
        ana.meets(&dee);
        bo.meets(&dee);
        cy.meets(&bo);
        cy.meets(&dee);
        let shown = [
            (bo.id(), "Bo".to_owned()),
            (cy.id(), "Cy".to_owned()),
            (dee.id(), "Dee".to_owned()),
        ];
        let g = ana.core.create_group("Boats", "Ana", &shown).unwrap();
        dee.takes(&g, &ana.all_of(&g));
        let (_, gone) = dee.core.write_entry(&g, vec![SpaceOp::leave()]).unwrap();
        bo.takes(&g, &ana.all_of(&g));
        bo.takes(&g, std::slice::from_ref(&gone));
        assert!(bo.space(&g).left_since_epoch());
        let c = relationship::conversation(bo.space(&g)).unwrap();
        let entries = bo.all_of(&g).len();
        let waits = bo
            .core
            .write_entry(&g, vec![relationship::create_message(c, "hello")])
            .unwrap_err();
        let waits = waits.downcast_ref::<WaitsForLogs>().expect("it waits");
        assert_eq!(waits.members, [cy.id()]);
        assert_eq!(bo.all_of(&g).len(), entries, "nothing is written");
        assert_eq!(bo.core.logs_wanted(), [(g, vec![cy.id()])]);

        // Cy's log comes, and the write starts an epoch Cy is given
        bo.meets(&cy);
        assert!(bo.core.logs_wanted().is_empty());
        let hello = bo.says(&g, "hello");
        assert!(bo.began_an_epoch(&g));
        cy.takes(&g, &ana.all_of(&g));
        cy.takes(&g, &[gone, hello]);
        assert_eq!(cy.said(&g), ["hello"]);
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

        /// Notes `space` in the account, as joining it does.
        fn lists(&mut self, space: &SpaceId) {
            let acc = self.core.account_id().unwrap();
            let op = account::create_space(space, "Family");
            self.core.write_entry(&acc, vec![op]).unwrap();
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

    /// D324 (round 1220c): an invitation node Bo writes in the group for
    /// Cy opens on Cy's device alone, and only there is it found; Ana, in
    /// the same group, finds nothing. One copied into another space opens
    /// to nothing, since its seal names the space.
    #[test]
    fn an_invitation_in_a_group_is_found_by_its_invitee_alone() {
        let ([mut ana, mut bo, mut cy], g) = family();
        let at: std::net::SocketAddr = "127.0.0.1:7172".parse().unwrap();
        let mut inv = cardinal_contact::Invitation::new(
            bo.id(),
            [2; 32],
            cardinal_contact::EndpointAddr::new(cardinal_link::CarrierKind::Udp, at),
        );
        inv.for_identity = Some(cy.id());
        inv.name = Some("Bo".into());
        let ctx = cardinal_space::shared::invitation_context(&g);
        let sealed = cardinal_crypto::seal(&cy.enc(), &inv.to_record().encode(), &ctx);
        let op = cardinal_space::shared::create_invitation(sealed.to_record());
        let (_, written) = bo.core.write_entry(&g, vec![op]).unwrap();
        ana.takes(&g, std::slice::from_ref(&written));
        cy.takes(&g, std::slice::from_ref(&written));
        let found = crate::invited::found(&cy.core);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].inviter, bo.id());
        assert_eq!(found[0].invitation.for_identity, Some(cy.id()));
        assert!(crate::invited::found(&ana.core).is_empty());
        assert!(crate::invited::found(&bo.core).is_empty());
        // written for Ana instead, it opens on her device, not Cy's
        let sealed = cardinal_crypto::seal(&cy.enc(), &inv.to_record().encode(), &[0u8; 4]);
        let op = cardinal_space::shared::create_invitation(sealed.to_record());
        let (_, other) = bo.core.write_entry(&g, vec![op]).unwrap();
        cy.takes(&g, std::slice::from_ref(&other));
        assert_eq!(
            crate::invited::found(&cy.core).len(),
            1,
            "sealed for elsewhere"
        );
    }

    /// D345: nobody is added with whom a successor naming everyone would
    /// not fit, though a rotation would; and at the size where that stops,
    /// a real successor's genesis fits, everyone in it named and pinned.
    #[test]
    fn nobody_is_added_where_nobody_could_be_removed() {
        use cardinal_space::entry::{Succession, MAX_SEALED_SIZE};
        let ([mut ana, _bo, _cy], g) = family();
        let key = HybridKeyPair::generate().public_key().clone();
        let who = |i: usize| -> [u8; 32] { *blake3::hash(&i.to_le_bytes()).as_bytes() };
        let one = |i: usize| {
            (
                [(who(i), key.clone())],
                [group::create_member(&who(i), "Grandma Josephine", true)],
            )
        };
        let mut n = 0;
        loop {
            let core = &mut ana.core;
            let (added, ops) = one(n);
            if let Err(e) = core.leaves_room_to_remove(&g, &added, &ops) {
                assert!(e.to_string().contains("is full"), "{e}");
                break;
            }
            // one entry for many: only the last ones are tried one by one
            let many = if n < 150 { 50 } else { 1 };
            let added: Vec<_> = (n..n + many).map(|i| (who(i), key.clone())).collect();
            let ops = (n..n + many).map(|i| one(i).1[0].clone()).collect();
            let ident = core.identity.as_ref().unwrap();
            let h = core.spaces.get_mut(&g).unwrap();
            h.add_members(ident, &core.keys, &added, group::WRITER, ops)
                .unwrap();
            n += many;
        }
        let core = &ana.core;
        let sp = core.spaces[&g].space.as_ref().unwrap();
        let named = sp.present();
        assert_eq!(named.len(), n + 3);
        assert!((165..190).contains(&named.len()), "{}", named.len());
        assert!(rotation_fits(named.len() + 1), "a rotation has room yet");

        let state = sp.state().clone();
        let mut all: Vec<SpaceOp> = named
            .iter()
            .map(|w| {
                SpaceOp::add_member(
                    *w,
                    if *w == ana.id() {
                        group::OWNER
                    } else {
                        group::WRITER
                    },
                )
            })
            .collect();
        all.extend(group::reassert_ops(sp, &state));
        let mut judged: Vec<_> = named.iter().map(|w| (*w, vec![*w])).collect();
        judged.sort();
        let from = Succession {
            succeeds: Some(g),
            initial_state: Some(cardinal_encoding::Record::new().with(1, [7u8; 100])),
            cut: sp.heads(),
            judged_with: judged,
            fresh_start: true,
        };
        let refs = vec![&key; named.len()];
        let (_, genesis) = Space::create_successor_in(
            &sp.space_suite(),
            (
                sp.profile(),
                &from,
                cardinal_space::EpochKey::generate(),
                state,
            ),
            &core.identity.as_ref().unwrap().log,
            &core.keys.device.space,
            &refs,
            all,
            Some(now_ms()),
        )
        .unwrap();
        let real = genesis.encode().len();
        let counted = succession::successor_size(sp, &[], &[], |w| core.log_of(w));
        eprintln!(
            "{} members: a genesis of {real}, counted as {counted}",
            named.len()
        );
        assert!(real <= MAX_SEALED_SIZE - SPARE / 2, "{real}");
        assert!(counted.abs_diff(real) < SPARE / 4, "{counted} for {real}");
    }

    /// D175 #5: software refuses an `add_member` whose next rotation would
    /// not fit in 256 KiB, so that nobody is added only to be locked out.
    #[test]
    fn an_addition_the_next_rotation_could_not_carry_is_refused() {
        assert!(rotation_fits(200) && !rotation_fits(220));
        let ([mut ana, _bo, _cy], g) = family();
        let stranger = HybridKeyPair::generate().public_key().clone();
        let core = &mut ana.core;
        let ident = core.identity.as_ref().unwrap();
        let h = core.spaces.get_mut(&g).unwrap();
        let kept = h.member_keys.clone();
        h.member_keys = vec![stranger.clone(); 215];
        let added = [([9; 32], stranger.clone())];
        let e = h
            .add_members(ident, &core.keys, &added, group::WRITER, vec![])
            .unwrap_err();
        assert!(e.to_string().contains("cannot take another member"), "{e}");
        h.member_keys = kept;
        assert!(h
            .add_members(ident, &core.keys, &added, group::WRITER, vec![])
            .is_ok());
    }

    /// D174: a `succeed` names its genesis's sealed id (field 4), so a
    /// member who can open none of its wraps knows it was left out,
    /// whatever field 2, display only, says.
    #[test]
    fn a_member_left_out_is_told_whatever_the_succeed_says() {
        let ([mut ana, mut bo, mut cy], g) = family();
        let stores = [(); 3].map(|_| cardinal_blob::MemStore::new());
        let done = ana
            .core
            .succeed_saying_nobody(&stores[0], &g, &[(bo.id(), WRITER)])
            .unwrap();
        let s = done.new;
        let end = ana.space(&g).succeeds_naming(&s);
        let named = ana.space(&g).entry(&end[0]).unwrap().ops().iter().any(
            |o| matches!(o.body(), SpaceOpBody::Succeed { left_out, .. } if left_out.is_empty()),
        );
        assert!(named, "field 4 written, field 2 empty");
        bo.syncs(&ana, &g, &stores[1]);
        assert!(bo.holds(&s));
        cy.syncs(&ana, &g, &stores[2]);
        assert!(!cy.holds(&s));
        let (why, _) = cy.core.succession_news(&g);
        assert!(why.is_some_and(|w| w.contains("left out")));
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

    /// `spaces.md#the-successor`, `start` field 4: the initial state is
    /// sealed with the convergence secret of the successor's first epoch,
    /// so a device that checks it once the successor has moved to a later
    /// epoch still finds that it matches, and follows.
    #[test]
    fn a_successor_checked_after_a_new_epoch_there_is_followed() {
        let ([mut ana, bo, cy], g) = family();
        let mut dan = Person::new();
        for who in [&ana, &bo, &cy] {
            dan.meets(who);
        }
        ana.meets(&dan);
        let dan_shown = [(dan.id(), "Dan".to_owned())];
        ana.core.add_to_group(&g, &dan_shown).unwrap();
        let store = cardinal_blob::MemStore::new();
        let s = ana
            .core
            .succeed(&store, &g, &[(dan.id(), WRITER)])
            .unwrap()
            .new;
        // Ana's identity moves to a new encryption key, and her device
        // starts a new epoch in the successor.
        let moved = ana.changes_key();
        ana.core.ingest_identity(&[moved], None).unwrap();
        ana.core.rotate_if_due(&s).unwrap().unwrap();
        assert!(ana.began_an_epoch(&s));
        let first = ana.space(&s).entry(&s).unwrap().epoch();
        assert_ne!(ana.space(&s).current_epoch(), Some(first));
        // Dan, who has not got the group yet, is given the successor whole, and
        // opens it on its initial state, unchecked.
        dan.meets(&ana);
        dan.takes(&s, &ana.set_of(&s));
        let (_, reference) = dan.core.initial_wanted().pop().unwrap();
        let reference = cardinal_blob::BlobRef::from_record(&reference).unwrap();
        let fetch = cardinal_blob::NoFetch;
        let mut reader = cardinal_blob::BlobReader::new(&store, &fetch, reference);
        let mut canonical = Vec::new();
        std::io::Read::read_to_end(&mut reader, &mut canonical).unwrap();
        dan.core.take_initial(&s, &canonical).unwrap();
        assert!(dan.holds(&s));
        assert_eq!(dan.space(&s).current_epoch(), ana.space(&s).current_epoch());
        // Then the group comes, with its end: checked now, against the
        // first epoch's secret, it matches, and he stays.
        dan.syncs(&ana, &g, &cardinal_blob::MemStore::new());
        assert!(dan.holds(&s));
        let (why, _) = dan.core.succession_news(&g);
        assert!(
            why.as_ref().is_none_or(|w| !w.contains("does not match")),
            "{why:?}"
        );
    }

    /// D190 (`spaces.md#moving-to-a-stronger-suite`): Ana moves Family to
    /// space suite 2. Everyone is carried as they were, and the move's
    /// genesis is in the old space's trail. Bo, away, comes back and walks
    /// to it. Cy follows it too, from the move's genesis in the trail
    /// alone, with no `succeed` naming it (M1). A move only by the owner,
    /// and only to a suite that replaces the space's own. (Which successor
    /// stands among a move and rivals named in the old suite is
    /// `space/tests/suite2.rs`'s.)
    #[test]
    fn a_suite_move_is_followed_from_its_genesis() {
        let ([mut ana, mut bo, mut cy], g) = family();
        let stores = [(); 3].map(|_| cardinal_blob::MemStore::new());
        let (one, two) = (
            cardinal_identity::suites::space_suite_1(),
            cardinal_identity::suites::space_suite_2(),
        );
        assert!(ana.core.move_to_suite(&stores[0], &g, &one).is_err());
        assert!(
            bo.core.move_to_suite(&stores[1], &g, &two).is_err(),
            "only the owner"
        );
        let moved = ana.core.move_to_suite(&stores[0], &g, &two).unwrap();
        let m = moved.new;
        assert_eq!(ana.space(&m).space_suite(), two);
        assert_eq!(ana.space(&m).role_of(&bo.id()), Some(WRITER));
        assert_eq!(ana.space(&m).role_of(&cy.id()), Some(WRITER));
        assert_eq!(ana.space(&g).successor(), Some(m));
        assert!(ana.said(&m).contains(&"hello from ana".to_owned()));
        // Bo comes back: he takes the old space and its trail, and follows
        // the move.
        bo.syncs(&ana, &g, &stores[1]);
        assert!(bo.holds(&m), "bo follows the move");
        assert_eq!(bo.core.current(&g), m);
        bo.core
            .write_entry(
                &m,
                vec![relationship::create_message(
                    relationship::conversation(bo.space(&m)).unwrap(),
                    "in suite 2",
                )],
            )
            .unwrap();
        // Cy gets the move's genesis in the trail alone, no `succeed` with
        // it: the genesis decides (M1).
        let trail: Vec<Vec<u8>> = moved.old_entries[1..].to_vec();
        cy.takes(&g, &trail);
        cy.core.follow(&stores[2]);
        assert!(cy.holds(&m), "cy follows from the genesis alone");
        assert_eq!(cy.core.current(&g), m);
        assert_eq!(cy.space(&g).moves(), vec![m]);
    }

    /// D210 (`spaces.md#moving-to-a-stronger-suite`, "What a move
    /// carries"): a move written after something ended the space carries
    /// what came before the ending, and not the ending: its cut neither
    /// holds the `succeed` nor descends from it. Its members are every
    /// member who has not left, each with their role: Cy, who left, is not
    /// named.
    #[test]
    fn a_move_after_an_ending_carries_what_came_before_it_and_who_stayed() {
        let ([mut ana, bo, mut cy], g) = family();
        let stores = [(); 2].map(|_| cardinal_blob::MemStore::new());
        let two = cardinal_identity::suites::space_suite_2();
        let (_, left) = cy.core.write_entry(&g, vec![SpaceOp::leave()]).unwrap();
        ana.takes(&g, &[left]);
        ana.says(&g, "before the end");
        let ordinary = ana
            .core
            .succeed(&stores[0], &g, &[(bo.id(), WRITER)])
            .unwrap()
            .new;
        assert!(ana.space(&g).ended());
        let moved = ana.core.move_to_suite(&stores[1], &g, &two).unwrap();
        let m = moved.new;
        assert_ne!(m, ordinary);
        let old = ana.space(&g);
        let ending: Vec<EntryId> = old
            .dag()
            .log_order()
            .iter()
            .copied()
            .filter(|id| {
                old.entry(id).is_some_and(|e| {
                    e.ops().iter().any(|o| {
                        matches!(o.body(), cardinal_space::entry::SpaceOpBody::Succeed { .. })
                    })
                })
            })
            .collect();
        assert_eq!(ending.len(), 1, "the ordinary succession's succeed");
        let cut = ana.space(&m).succession().unwrap().cut.clone();
        assert!(!cut.is_empty());
        for c in &cut {
            assert!(old.validity().is_valid(c), "the cut is valid entries");
            assert!(
                *c != ending[0] && !old.dag().is_ancestor(&ending[0], c),
                "nothing of the ending"
            );
        }
        assert!(ana.said(&m).contains(&"before the end".to_owned()));
        assert_eq!(ana.space(&m).role_of(&bo.id()), Some(WRITER));
        assert_eq!(ana.space(&m).role_of(&cy.id()), None, "cy left");
        assert_eq!(ana.space(&m).space_suite(), two);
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
            root: cardinal_crypto::RootKey::generate(),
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
        // still so once his list was written there again with the old one,
        // as a change to another host's entry does; and then no more
        let writes = |bo: &mut Person, token: [u8; 16]| {
            let mut reach = bo.core.reach_of(&s, &me);
            reach[0].token = token;
            let set = relationship::set_reach(&me, &reach);
            bo.core.write_entry(&s, vec![set]).unwrap();
        };
        writes(&mut bo, [4; 16]);
        assert_eq!(bo.core.carried_tokens_to_replace(&s, &me), [[4; 16]]);
        writes(&mut bo, [5; 16]);
        assert!(bo.core.carried_tokens_to_replace(&s, &me).is_empty());
        let due = bo.core.own_entry_due(&s, true, None, |_| true, || [6; 16]);
        assert!(due.is_none());
    }

    /// D332. A token opens what comes after only while everyone who was
    /// given it is a member: not once a succession, however long ago, left
    /// one of them out, and not once one left; a token given since is fit.
    #[test]
    fn a_token_someone_who_is_out_was_given_is_not_fit() {
        use crate::allowing::{fit, Fit};
        let ([mut ana, mut bo, cy], g) = family();
        let store = cardinal_blob::MemStore::new();
        let names = |bo: &mut Person, space: &SpaceId, token: [u8; 16]| {
            let me = bo.id();
            let reach = relationship::Reach {
                endpoints: Vec::new(),
                host: [9; 32],
                token,
                extra: Default::default(),
            };
            let set = relationship::set_reach(&me, &[reach]);
            bo.core.write_entry(space, vec![set]).unwrap().1
        };
        let set = names(&mut bo, &g, [4; 16]);
        ana.takes(&g, &[set]);
        assert_eq!(fit(&bo.core, &g, &[4; 16]), Fit::Good);
        assert_eq!(fit(&bo.core, &g, &[5; 16]), Fit::Unknown);
        // nobody left out: the same token
        let all = [(bo.id(), WRITER), (cy.id(), WRITER)];
        let same = ana.core.succeed(&store, &g, &all).unwrap().new;
        bo.syncs(&ana, &g, &store);
        assert_eq!(fit(&bo.core, &same, &[4; 16]), Fit::Good);
        // Cy left out, and after that nobody: he still knows the token
        let less = [(bo.id(), WRITER)];
        let without = ana.core.succeed(&store, &same, &less).unwrap().new;
        bo.syncs(&ana, &same, &store);
        assert_eq!(fit(&bo.core, &without, &[4; 16]), Fit::LeftOut);
        // nor once it is written there again, with a list that changed
        names(&mut bo, &without, [4; 16]);
        assert_eq!(fit(&bo.core, &without, &[4; 16]), Fit::LeftOut);
        let after = ana.core.succeed(&store, &without, &less).unwrap().new;
        bo.syncs(&ana, &without, &store);
        assert_eq!(fit(&bo.core, &after, &[4; 16]), Fit::LeftOut);
        names(&mut bo, &after, [6; 16]);
        assert_eq!(fit(&bo.core, &after, &[6; 16]), Fit::Good);

        // and one who leaves of their own accord
        let ([mut ana, mut bo, _], g) = family();
        names(&mut bo, &g, [4; 16]);
        let (_, gone) = ana
            .core
            .write_entry(&g, relationship::leave_ops(&ana.id()))
            .unwrap();
        assert_eq!(fit(&bo.core, &g, &[4; 16]), Fit::Good);
        bo.takes(&g, &[gone]);
        assert_eq!(fit(&bo.core, &g, &[4; 16]), Fit::Left);
        names(&mut bo, &g, [4; 16]);
        assert_eq!(fit(&bo.core, &g, &[4; 16]), Fit::Left);
        names(&mut bo, &g, [7; 16]);
        assert_eq!(fit(&bo.core, &g, &[7; 16]), Fit::Good);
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
                root: cardinal_crypto::RootKey::generate(),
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
        successor_of_an_unknown_base(false, Record::new().with(1, [9u8; 32]));
    }

    /// D136 (`spaces.md#following`): the same for a successor of this
    /// base whose genesis names a space suite this software does not read,
    /// in the same words.
    #[test]
    fn a_successor_of_a_suite_this_software_does_not_read_is_not_followed() {
        // suite 2 is read here: a suite 3 stands for one that is not
        let three = *blake3::hash(b"cardinal draft space suite: 3").as_bytes();
        let protocol = Record::new().with(1, [0u8; 32]).with(3, three);
        successor_of_an_unknown_base(false, protocol.clone());
        successor_of_an_unknown_base(true, protocol);
    }

    /// D118: the same, where the successor's genesis carries signature
    /// records of another suite's lengths. It is held unjudged, not
    /// refused as malformed, and the member is told to update.
    #[test]
    fn a_successor_of_another_suite_is_held_and_named() {
        successor_of_an_unknown_base(true, Record::new().with(1, [9u8; 32]));
    }

    fn successor_of_an_unknown_base(other_suite: bool, protocol: Record) {
        use cardinal_space::{EpochKey, SealedEntry, SpaceEntryBuilder};
        let ([ana, mut bo, _cy], g) = family();
        let store = cardinal_blob::MemStore::new();
        let ident = ana.core.identity.as_ref().unwrap();
        let signing = &ana.core.keys.device.space;
        let start = Record::new()
            .with(0, 1u32)
            .with(1, 4u32)
            .with(3, g)
            .with(5, protocol);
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
        let (s, sealed) = if other_suite {
            let sig = Record::new()
                .with(1, vec![5u8; 1312])
                .with(2, vec![6u8; 2420]);
            let signed = genesis.try_signed().unwrap();
            let plaintext = Record::new()
                .with(0, 1u32)
                .with(1, signed.body().to_vec())
                .with(2, vec![cardinal_encoding::Value::from(sig)])
                .encode();
            let id = cardinal_encoding::SignedObject::decode_any_suite(&plaintext)
                .unwrap()
                .id();
            (
                id,
                SealedEntry::seal_bytes(plaintext, &epoch, Some(wraps)).unwrap(),
            )
        } else {
            let sealed = SealedEntry::seal(&genesis, &epoch, Some(wraps)).unwrap();
            (genesis.id(), sealed)
        };
        let mut ana = ana;
        let (_, end) = ana
            .core
            .write_entry(&g, vec![SpaceOp::succeed_naming(s, &[], [0; 32])])
            .unwrap();
        let mut all = ana.all_of(&g);
        all.push(end);
        all.push(sealed.encode());
        bo.takes(&g, &all);
        bo.core.follow(&store);
        assert!(!bo.holds(&s));
        assert!(bo.holds(&g));
        let (ended, _) = bo.core.succession_news(&g);
        assert_eq!(
            ended.as_deref(),
            Some("This app can't follow Family: it uses a format this app doesn't read")
        );
    }

    /// D131 (`evolution.md#a-base-a-device-does-not-know`): each later
    /// sealed entry of a space held unjudged is opened with the epoch key
    /// a wrap carries to the person, and its nonce and inner fields 7 and
    /// 8 checked against the sealed fields 1 and 4. One that does not
    /// answer is malformed and not held; one whose key no wrap has given
    /// yet waits (D216), and is checked once a wrap gives it. The space
    /// stays unjudged throughout.
    #[test]
    fn a_held_spaces_later_entries_are_opened_and_checked() {
        use cardinal_encoding::Value;
        use cardinal_space::{EpochKey, SealedEntry};
        let [ana, mut bo] = [Person::new(), Person::new()];
        let sig = Record::new()
            .with(1, vec![5u8; 1312])
            .with(2, vec![6u8; 2420]);
        let entry = |body: Record, key: &EpochKey, wraps: Option<Vec<cardinal_crypto::Sealed>>| {
            let plaintext = Record::new()
                .with(0, 1u32)
                .with(1, body.encode())
                .with(2, vec![Value::from(sig.clone())])
                .encode();
            SealedEntry::seal_bytes(plaintext, key, wraps).unwrap()
        };
        let inner = |epoch: &EpochKey, wraps_hash: Option<[u8; 32]>| {
            Record::new()
                .with(0, 4u32)
                .with(3, [1u8; 7])
                .with(5, "ops of another base")
                .with(7, epoch.id())
                .with_opt(8, wraps_hash)
        };
        let one = EpochKey::generate();
        let two = EpochKey::generate();
        let wraps = vec![one.wrap(&ana.enc()), one.wrap(&bo.enc())];
        let start = Record::new()
            .with(0, 1u32)
            .with(1, 4u32)
            .with(5, Record::new().with(1, [9u8; 32]));
        let genesis = entry(
            Record::new()
                .with(0, 4u32)
                .with(3, [1u8; 7])
                .with(5, Value::list([start]))
                .with(7, one.id())
                .with(8, cardinal_space::entry::wraps_hash(&wraps)),
            &one,
            Some(wraps),
        );
        let s = {
            let ring = cardinal_space::Keyring::new();
            let refs: Vec<&HybridKeyPair> = bo.core.identity.as_ref().unwrap().enc.iter().collect();
            genesis.held_genesis(&ring, &refs).unwrap().0
        };
        let good = entry(inner(&one, None), &one, None);
        let another_epoch = entry(inner(&two, None), &one, None);
        let bound_to_nothing = entry(inner(&one, Some([2; 32])), &one, None);
        let waits = entry(inner(&two, None), &two, None);
        let waits_bad = entry(inner(&two, Some([3; 32])), &two, None);
        let held =
            |bo: &Person, e: &SealedEntry| bo.core.spaces[&s].set.contains_id(&e.sealed_id());
        bo.takes(
            &s,
            &[
                &genesis,
                &good,
                &another_epoch,
                &bound_to_nothing,
                &waits,
                &waits_bad,
            ]
            .map(|e| e.encode()),
        );
        assert!(!bo.holds(&s), "held unjudged");
        assert!(held(&bo, &genesis) && held(&bo, &good));
        assert!(
            !held(&bo, &another_epoch),
            "field 7 is not the sealed epoch"
        );
        assert!(!held(&bo, &bound_to_nothing), "field 8 binds no wraps");
        assert!(
            held(&bo, &waits) && held(&bo, &waits_bad),
            "no key yet: they wait"
        );
        // the start of epoch two, carrying its key to Bo
        let to_bo = vec![two.wrap(&ana.enc()), two.wrap(&bo.enc())];
        let rotation = entry(
            inner(&two, Some(cardinal_space::entry::wraps_hash(&to_bo))),
            &two,
            Some(to_bo),
        );
        bo.takes(&s, &[rotation.encode()]);
        assert!(!bo.holds(&s));
        assert!(held(&bo, &rotation) && held(&bo, &waits));
        assert!(!held(&bo, &waits_bad), "checked once its key came");
        assert!(held(&bo, &genesis) && held(&bo, &good));
    }

    /// `profiles.md#read-positions`: marking a group read covers what two
    /// members said at once, neither after the other: the group says
    /// unread 0 until something new arrives (the GTK round's "1 unread for
    /// good" after `mark-read`).
    #[test]
    fn marking_a_group_read_covers_messages_said_at_once() {
        use cardinal_space::journal;
        let ([mut ana, mut bo, mut cy], g) = family();
        let me = ana.id();
        let unread = |p: &Person| {
            let all = relationship::messages(p.space(&g));
            let read = p.core.read_here(&g, &all);
            all.iter()
                .zip(read)
                .filter(|(m, read)| m.author != me && !read)
                .count()
        };
        // as `mark-read` does: the positions, written in the journal
        let mark = |p: &mut Person| {
            let all = relationship::messages(p.space(&g));
            let upto = crate::contacts::read_upto(p.space(&g), &all, &me);
            let written = p
                .core
                .write_journal(|st| journal::positions_ops(st, &g, &upto))
                .unwrap();
            written.len()
        };
        mark(&mut ana);
        assert_eq!(unread(&ana), 0);
        // Bo and Cy, each without the other's
        let b = bo.says(&g, "from bo");
        let c = cy.says(&g, "from cy");
        ana.takes(&g, &[b, c]);
        assert_eq!(unread(&ana), 2);
        mark(&mut ana);
        assert_eq!(unread(&ana), 0, "both read");
        // something new: one unread, and read again
        bo.takes(&g, &ana.all_of(&g));
        let again = bo.says(&g, "after both");
        ana.takes(&g, &[again]);
        assert_eq!(unread(&ana), 1);
        mark(&mut ana);
        assert_eq!(unread(&ana), 0);
    }

    #[test]
    fn a_successor_opened_unchecked_is_left_when_it_does_not_match() {
        let ([mut ana, _bo, _cy], g) = family();
        let mut dan = Person::new();
        dan.meets(&ana);
        ana.meets(&dan);
        // the members' logs, which their entries are checked against (D207)
        dan.meets(&_bo);
        dan.meets(&_cy);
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
            &ana.core.keys.device.space,
            &[&ana.enc(), &dan.enc()],
            vec![
                SpaceOp::add_member(ana.id(), OWNER),
                SpaceOp::add_member(dan.id(), WRITER),
            ],
            Some(now_ms()),
        )
        .unwrap();
        let s = forged.id();
        let (_, end) = ana
            .core
            .write_entry(&g, vec![SpaceOp::succeed_naming(s, &[], [0; 32])])
            .unwrap();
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

    /// What Bo changed of a file of Cy's that the group's successor does not
    /// have cannot be sent again: Cy's file is Cy's to send. It is counted
    /// so, whatever else he sends, and what he deleted himself is no work of
    /// his any more.
    #[test]
    fn a_change_to_what_the_successor_does_not_have_is_counted_apart() {
        use cardinal_space::files::{create_file, set_content, Content};
        let ([mut ana, mut bo, mut cy], g) = family();
        let store = cardinal_blob::MemStore::new();
        let content = |n: u8| Content::Inline(vec![n]);
        let op = create_file(cardinal_space::ROOT, "seeds.csv", &content(1), 0o644, None);
        let (made, sealed) = cy.core.write_entry(&g, vec![op]).unwrap();
        bo.takes(&g, &[sealed]);
        let file = cardinal_space::entry::derived_id(&made, 0);
        bo.core
            .write_entry(&g, vec![set_content(file, &content(2))])
            .unwrap();
        bo.says(&g, "kept");
        let c = relationship::conversation(bo.space(&g)).unwrap();
        let op = relationship::create_message(c, "thought better of");
        let (said, _) = bo.core.write_entry(&g, vec![op]).unwrap();
        let said = cardinal_space::entry::derived_id(&said, 0);
        bo.core
            .write_entry(&g, vec![SpaceOp::delete(said)])
            .unwrap();
        let named = [(bo.id(), WRITER), (cy.id(), WRITER)];
        let s = ana.core.succeed(&store, &g, &named).unwrap().new;
        for p in [&mut bo, &mut cy] {
            p.syncs(&ana, &g, &store);
        }
        let counts = |p: &Person| (p.core.held_back(&s), p.core.not_sendable(&s));
        assert_eq!(counts(&bo), (1, 1));
        assert_eq!(counts(&cy), (1, 0));
        assert_eq!(bo.core.send_again(&s).unwrap().len(), 1);
        assert_eq!(counts(&bo), (0, 1));
        assert!(bo.said(&s).contains(&"kept".to_owned()));
        assert!(!bo.said(&s).contains(&"thought better of".to_owned()));
        assert!(bo.core.send_again(&s).unwrap().is_empty());
        assert_eq!(counts(&bo), (0, 1));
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

    /// `spaces.md#what-the-successor-does-not-carry`, "A leave": a member
    /// who had left, and whose device still holds the space, says so again
    /// in the successor that names them, with a new `leave`.
    #[test]
    fn a_leave_is_said_again_in_the_successor() {
        let ([mut ana, mut bo, mut cy], g) = family();
        let stores = [(); 3].map(|_| cardinal_blob::MemStore::new());
        // Cy leaves, and Ana has not heard when she succeeds the group.
        cy.core
            .write_entry(&g, relationship::leave_ops(&cy.id()))
            .unwrap();
        assert!(cy.space(&g).has_left(&cy.id()));
        let named = [(bo.id(), WRITER), (cy.id(), WRITER)];
        let s = ana.core.succeed(&stores[0], &g, &named).unwrap().new;
        // Cy's device follows, and says it again there, once.
        cy.syncs(&ana, &g, &stores[2]);
        assert!(cy.holds(&s));
        assert!(cy.space(&s).has_left(&cy.id()));
        assert_eq!(cy.space(&s).leaves_of(&cy.id()).len(), 1);
        cy.core.follow(&stores[2]);
        assert_eq!(cy.space(&s).leaves_of(&cy.id()).len(), 1);
        // and the others hear it there
        ana.takes(&s, &cy.set_of(&s));
        assert!(ana.space(&s).has_left(&cy.id()));
        // Bo, who had not left, says nothing of the sort.
        bo.syncs(&ana, &g, &stores[1]);
        assert!(bo.holds(&s) && !bo.space(&s).has_left(&bo.id()));
    }

    /// `spaces.md#what-comes-across`, "State": a member added to a
    /// successor, who holds nothing before it, sees what it carried shown
    /// as carried over, put there by its writer, with the authors the state
    /// names; a member who checked it sees it as any other.
    #[test]
    fn what_a_member_added_later_could_not_check_is_shown_as_carried_over() {
        let ([mut ana, mut bo, cy], g) = family();
        let stores = [(); 3].map(|_| cardinal_blob::MemStore::new());
        let named = [(bo.id(), WRITER), (cy.id(), WRITER)];
        let s = ana.core.succeed(&stores[0], &g, &named).unwrap().new;
        bo.syncs(&ana, &g, &stores[1]);
        assert!(bo.holds(&s));
        assert_eq!(bo.core.carried_unchecked(&s), None, "he checked it");
        let mut dan = Person::new();
        dan.meets(&ana);
        ana.meets(&dan);
        let dan_shown = [(dan.id(), "Dan".to_owned())];
        ana.core.add_to_group(&s, &dan_shown).unwrap();
        let after = ana.says(&s, "welcome dan");
        let _ = after;
        dan.takes(&s, &ana.all_of(&s));
        let canonical =
            std::fs::read(Holder::dir(&ana.core.paths, &s).join("initial-state.bin")).unwrap();
        dan.core.take_initial(&s, &canonical).unwrap();
        assert!(dan.holds(&s));
        let shown = dan.core.carried_unchecked(&s).unwrap();
        assert_eq!(shown.by, ana.id());
        let messages = relationship::messages(dan.space(&s));
        let texts: Vec<&str> = messages.iter().map(|m| m.text.as_str()).collect();
        assert_eq!(texts, ["hello from ana", "hi", "hi", "welcome dan"]);
        // the three it carried are marked, by whom the state says wrote
        // them; what was written in the successor is not
        let marked: Vec<Option<&[u8; 32]>> =
            messages.iter().map(|m| shown.nodes.get(&m.id)).collect();
        let (a, b, c) = (ana.id(), bo.id(), cy.id());
        let hi_by: Vec<[u8; 32]> = marked[1..3].iter().map(|x| *x.unwrap()).collect();
        assert_eq!(marked[0], Some(&a));
        assert!(hi_by.contains(&b) && hi_by.contains(&c));
        assert_eq!(marked[3], None);
        // as a window is shown it (interface round of 2026-12-09): each
        // message marked `carried` as its listing marks it, and the group,
        // once joined, says who wrote what it carried
        let mark: Vec<Option<bool>> = messages
            .iter()
            .map(|m| crate::groups::carried_mark(Some(&shown), &m.id))
            .collect();
        assert_eq!(mark, [Some(true), Some(true), Some(true), None]);
        let acc = dan.core.account_id().unwrap();
        let ops = dan.core.joining_ops(&s, "Family");
        dan.core.write_entry(&acc, ops).unwrap();
        let listed = crate::groups::list_of(&dan.core);
        let x = listed.groups.iter().find(|x| x.group == s).unwrap();
        assert!(x.carried_by.is_some());
        let by_name = crate::groups::list_of_by_name(&dan.core);
        assert_eq!(
            by_name["groups"][0]["carried_by"],
            x.carried_by.as_deref().unwrap()
        );
        // Bo, who checked it, is shown nothing carried
        let listed = crate::groups::list_of(&bo.core);
        let x = listed.groups.iter().find(|x| x.group == s).unwrap();
        assert_eq!(x.carried_by, None);
    }

    /// `spaces.md#what-comes-across`, "History": the versions of a file in
    /// a successor are shown with those of the space it succeeds behind
    /// them, as one; what arrived there outside its history is not.
    #[test]
    fn a_files_history_goes_on_behind_its_successor() {
        use cardinal_space::files::{set_content, Content, Kinds};
        let ([mut ana, mut bo, cy], g) = family();
        let stores = [(); 3].map(|_| cardinal_blob::MemStore::new());
        let text = |t: &str| Content::Inline(t.as_bytes().to_vec());
        let file = Kinds::SHARED.create_file(ROOT, "plan.txt", &text("one"), 0o644, None);
        let (made, f) = ana.core.write_entry(&g, vec![file]).unwrap();
        let node = cardinal_space::entry::derived_id(&made, 0);
        let (_, two) = ana
            .core
            .write_entry(&g, vec![set_content(node, &text("two"))])
            .unwrap();
        bo.takes(&g, &[f, two]);
        // Bo writes a version nobody had heard of by the end.
        let late = bo
            .core
            .write_entry(&g, vec![set_content(node, &text("late"))])
            .unwrap()
            .1;
        let named = [(bo.id(), WRITER), (cy.id(), WRITER)];
        let s = ana.core.succeed(&stores[0], &g, &named).unwrap().new;
        ana.takes(&g, &[late]);
        ana.core
            .write_entry(&s, vec![set_content(node, &text("three"))])
            .unwrap();
        let shown = |p: &Person| -> Vec<String> {
            crate::file_history::versions_behind(&p.core, &s, &node)
                .into_iter()
                .map(|w| match w.content {
                    Some(Content::Inline(b)) => String::from_utf8(b).unwrap(),
                    _ => String::new(),
                })
                .collect()
        };
        assert_eq!(shown(&ana), ["one", "two", "three"]);
        // version 2 is the old space's, by the one numbering
        let two = crate::file_history::version_of(&ana.core, &s, &node, "plan.txt", 2).unwrap();
        assert_eq!(two, text("two"));
    }

    /// D295 (`spaces.md#what-the-successor-does-not-carry`): Bo, an admin,
    /// adds Dee after the cut of Ana's succession, which does not hold
    /// her: `groups` tells Bo, and nobody else, to add her again or not.
    /// And what Bo's device wrote that the successor carried is what
    /// removing that device offers to delete.
    #[test]
    fn an_addition_after_the_cut_is_shown_to_whoever_made_it() {
        let ([mut ana, mut bo, mut cy], g) = family();
        let stores = [(); 3].map(|_| cardinal_blob::MemStore::new());
        let dee = Person::new();
        for p in [&mut ana, &mut bo, &mut cy] {
            p.core.ingest_other(dee.id(), &dee.log()).unwrap();
        }
        let (_, up) = ana
            .core
            .write_entry(&g, vec![SpaceOp::add_member(bo.id(), ADMIN)])
            .unwrap();
        bo.takes(&g, std::slice::from_ref(&up));
        cy.takes(&g, &[up]);
        // Ana succeeds it; Bo, who has not heard, adds Dee
        let named = [(bo.id(), ADMIN), (cy.id(), WRITER)];
        let s = ana.core.succeed(&stores[0], &g, &named).unwrap().new;
        let added = bo.core.add_to_space(&g, &[dee.id()], WRITER).unwrap();
        ana.takes(&g, &[added]);
        bo.syncs(&ana, &g, &stores[1]);
        assert!(bo.holds(&s) && bo.core.is_joined(&s));
        assert_eq!(bo.core.not_added(&s), [dee.id()]);
        let listed = crate::groups::list_of(&bo.core);
        let x = listed.groups.iter().find(|x| x.group == s).unwrap();
        assert_eq!(x.not_added_ids, Some(vec![crate::api::short_id(&dee.id())]));
        assert_eq!(x.not_added.as_ref().map(Vec::len), Some(1));
        let by_name = crate::groups::list_of_by_name(&bo.core);
        assert_eq!(
            by_name["groups"][0]["not_added_ids"][0],
            hex::encode(&dee.id()[..8])
        );
        // not Ana's, nor Cy's
        ana.core.follow(&stores[0]);
        assert!(ana.core.not_added(&s).is_empty());
        cy.syncs(&ana, &g, &stores[2]);
        assert!(cy.core.not_added(&s).is_empty());
        // Bo's "hi" was carried: removing his device offers it
        let key = bo.core.keys.key();
        let carried = ana.core.carried_from(&key);
        assert_eq!(carried.len(), 1);
        assert_eq!(carried[0].0, s);
        assert_eq!(carried[0].1.len(), 1, "his one message");
        assert!(ana.core.carried_from(&cy.core.keys.key())[0].1.len() == 1);
        assert!(ana.core.carried_from(&[7; 32]).is_empty());
    }

    /// D305 (231 `group-not-added-seen`): Bo puts aside the note of whom
    /// Ana's move left out, on his device as `group-refused-seen` is kept:
    /// `groups` gives Dee in `not_added` no longer, typed and by name, and
    /// still does not once his device has started again.
    #[test]
    fn whom_a_move_left_out_is_put_aside_on_this_device() {
        let ([mut ana, mut bo, cy], g) = family();
        let stores = [(); 3].map(|_| cardinal_blob::MemStore::new());
        let dee = Person::new();
        for p in [&mut ana, &mut bo] {
            p.core.ingest_other(dee.id(), &dee.log()).unwrap();
        }
        let (_, up) = ana
            .core
            .write_entry(&g, vec![SpaceOp::add_member(bo.id(), ADMIN)])
            .unwrap();
        bo.takes(&g, std::slice::from_ref(&up));
        let named = [(bo.id(), ADMIN), (cy.id(), WRITER)];
        let s = ana.core.succeed(&stores[0], &g, &named).unwrap().new;
        let added = bo.core.add_to_space(&g, &[dee.id()], WRITER).unwrap();
        ana.takes(&g, &[added]);
        bo.syncs(&ana, &g, &stores[1]);
        assert_eq!(bo.core.not_added(&s), [dee.id()]);
        let listed = |p: &Person| {
            let all = crate::groups::list_of(&p.core);
            let x = all.groups.into_iter().find(|x| x.group == s).unwrap();
            let by_name = crate::groups::list_of_by_name(&p.core)["groups"][0].clone();
            (x.not_added, x.not_added_ids, by_name)
        };
        let (names, ids, by_name) = listed(&bo);
        assert!(names.is_some() && ids.is_some());
        assert!(by_name["not_added"].is_array(), "{by_name}");
        bo.core.not_added_seen(&s);
        let (names, ids, by_name) = listed(&bo);
        assert_eq!((names, ids), (None, None), "put aside");
        assert!(by_name["not_added"].is_null(), "{by_name}");
        assert!(by_name["not_added_ids"].is_null(), "{by_name}");
        // kept on this device across a restart
        bo.restarts();
        assert_eq!(listed(&bo).0, None, "kept");
    }

    /// D305 (*group change* 10 `fresh`): the note of a move says it was a
    /// fresh start (D294), so that a window says what was deleted was left
    /// behind; an ordinary move does not say so.
    #[test]
    fn a_move_that_was_a_fresh_start_says_so() {
        let ([mut ana, mut bo, _cy], g) = family();
        let stores = [(); 3].map(|_| cardinal_blob::MemStore::new());
        let moved = |p: &Person, s: &SpaceId| {
            let all = crate::groups::list_of(&p.core);
            let x = all.groups.into_iter().find(|x| x.group == *s).unwrap();
            let by_name = crate::groups::list_of_by_name(&p.core)["groups"][0].clone();
            (x.moved.expect("the move is told"), by_name["moved"].clone())
        };
        let s = ana.core.start_fresh(&stores[0], &g).unwrap().new;
        bo.syncs(&ana, &g, &stores[1]);
        assert!(bo.holds(&s));
        let (typed, by_name) = moved(&bo, &s);
        assert_eq!(typed.fresh, Some(true));
        assert_eq!(by_name["fresh"], true, "{by_name}");
        // an ordinary move is not one
        let named = [(bo.id(), WRITER)];
        let t = ana.core.succeed(&stores[0], &s, &named).unwrap().new;
        bo.syncs(&ana, &s, &stores[1]);
        assert!(bo.holds(&t));
        let (typed, by_name) = moved(&bo, &t);
        assert_eq!(typed.fresh, None);
        assert!(by_name["fresh"].is_null(), "{by_name}");
    }

    /// D294 (`spaces.md#the-successor`, `#following` 3): a fresh start's
    /// initial state is the state at the cut without the nodes deleted
    /// there, every member and role kept, and members follow it; one that
    /// carries a deleted node all the same is not followed.
    #[test]
    fn a_fresh_start_leaves_deleted_things_behind() {
        let ([mut ana, mut bo, mut cy], g) = family();
        let stores = [(); 3].map(|_| cardinal_blob::MemStore::new());
        let gone = ana.says(&g, "take this back");
        let m = relationship::messages(ana.space(&g))
            .into_iter()
            .find(|x| x.text == "take this back")
            .unwrap()
            .id;
        let (_, del) = ana.core.write_entry(&g, vec![SpaceOp::delete(m)]).unwrap();
        bo.takes(&g, &[gone.clone(), del.clone()]);
        cy.takes(&g, &[gone, del]);
        assert!(ana.space(&g).state().node(&m).is_some_and(|n| n.deleted));
        // Bo makes it fresh? Only its owner does.
        assert!(bo.core.start_fresh(&stores[1], &g).is_err());
        let done = ana.core.start_fresh(&stores[0], &g).unwrap();
        let s = done.new;
        assert!(ana.space(&s).succession().unwrap().fresh_start);
        assert!(ana.space(&s).state().node(&m).is_none(), "nothing deleted");
        assert_eq!(ana.said(&s), ["hello from ana", "hi", "hi"]);
        assert_eq!(ana.role(&s, &bo), Some(WRITER));
        assert_eq!(ana.role(&s, &cy), Some(WRITER));
        // Bo's device checks it so, and follows.
        bo.syncs(&ana, &g, &stores[1]);
        assert!(bo.holds(&s) && bo.core.is_joined(&s));
        assert!(bo.space(&s).state().node(&m).is_none());
        // A fresh start that carries the deleted node is not what it says.
        let ([mut ana, mut bo, _], g) = family();
        let gone = ana.says(&g, "take this back");
        let m = relationship::messages(ana.space(&g))
            .into_iter()
            .find(|x| x.text == "take this back")
            .unwrap()
            .id;
        let (_, del) = ana.core.write_entry(&g, vec![SpaceOp::delete(m)]).unwrap();
        bo.takes(&g, &[gone, del]);
        let named = [(bo.id(), WRITER)];
        let s = ana
            .core
            .start_fresh_keeping_deleted(&stores[0], &g, &named)
            .unwrap()
            .new;
        assert!(ana.space(&s).state().node(&m).is_some());
        bo.syncs(&ana, &g, &stores[1]);
        assert!(!bo.core.is_joined(&s), "it fails check 3");
    }

    /// D335 (`state.md#what-the-owner-takes-down`): what only a message the
    /// owner took down refers to is no longer live, and is again once they
    /// put it back; and a fresh start leaves the message behind, which the
    /// members check and follow.
    #[test]
    fn what_the_owner_took_down_is_not_live_and_stays_behind_in_a_fresh_start() {
        let ([mut ana, mut bo, _cy], g) = family();
        let stores = [(); 3].map(|_| cardinal_blob::MemStore::new());
        let c = relationship::conversation(bo.space(&g)).unwrap();
        let blob = cardinal_blob::BlobRef {
            id: [7; 32],
            key: [8; 32],
            size: 5,
            levels: 0,
        };
        let picture = relationship::Attachment {
            name: "cy.jpg".into(),
            blob: blob.to_record(),
            media_type: "image/jpeg".into(),
        };
        let op = relationship::create_with(c, "look", None, &[picture]);
        let (e, wrote) = bo.core.write_entry(&g, vec![op]).unwrap();
        ana.takes(&g, &[wrote]);
        let m = cardinal_space::entry::derived_id(&e, 0);
        let live = |p: &Person| crate::fetch::state_blobs(p.space(&g)).contains(&blob);
        assert!(live(&ana) && live(&bo));
        let (_, down) = ana.core.write_entry(&g, vec![SpaceOp::delete(m)]).unwrap();
        bo.takes(&g, &[down]);
        assert!(!live(&ana) && !live(&bo));
        let (_, back) = ana.core.write_entry(&g, vec![SpaceOp::restore(m)]).unwrap();
        bo.takes(&g, &[back]);
        assert!(live(&ana) && live(&bo));
        let (_, down) = ana.core.write_entry(&g, vec![SpaceOp::delete(m)]).unwrap();
        bo.takes(&g, &[down]);
        let s = ana.core.start_fresh(&stores[0], &g).unwrap().new;
        assert!(ana.space(&s).state().node(&m).is_none());
        bo.syncs(&ana, &g, &stores[1]);
        assert!(bo.holds(&s) && bo.core.is_joined(&s));
        assert!(bo.space(&s).state().node(&m).is_none());
    }

    /// D311 (`profiles.md#journal-settings`, `spaces.md#following`): Bo's
    /// no to taking Family on is the journal setting `take on: declined
    /// <id>` = true, the id the entry that asked. His other device asks no
    /// more once it holds the journal; when Ana asks anew, both ask again.
    #[test]
    fn a_no_to_taking_a_group_on_holds_on_every_device_of_the_person() {
        use cardinal_space::{group, journal};
        let ([mut ana, mut bo, _cy], g) = family();
        let mut bo2 = bo.second_device();
        bo2.takes(&g, &ana.all_of(&g));
        let bo_id = bo.id();
        let ask = |ana: &mut Person, on: bool| {
            let me = group::members(ana.space(&g))
                .into_iter()
                .find(|m| m.identity == bo_id)
                .unwrap();
            let op = group::set_take_on(me.node.unwrap(), on);
            ana.core.write_entry(&g, vec![op]).unwrap().1
        };
        let asked = ask(&mut ana, true);
        for p in [&mut bo, &mut bo2] {
            p.takes(&g, std::slice::from_ref(&asked));
        }
        let first = bo.core.take_on_asked(&g).expect("asked");
        assert_eq!(bo2.core.take_on_asked(&g), Some(first));
        // Bo says no on one device: written in his journal, and that one
        // asks no more
        let written = bo.core.decline_take_on(&g).unwrap();
        let j = bo.core.journal_id().unwrap();
        assert!(written.iter().any(|(s, _)| *s == j));
        assert_eq!(bo.core.take_on_asked(&g), None);
        let name = format!("{}{}", journal::TAKE_ON_DECLINED, hex::encode(first));
        let held = bo.core.journal_settings(journal::TAKE_ON_DECLINED);
        assert_eq!(held, [(name, cardinal_encoding::Value::from(true))]);
        // his other device, once it holds the journal, asks no more
        assert!(bo2.core.take_on_asked(&g).is_some(), "not yet told");
        bo2.takes(&j, &bo.all_of(&j));
        assert_eq!(bo2.core.take_on_asked(&g), None, "the no holds there");
        // Ana withdraws and asks anew: a new ask, asked on both
        let withdrawn = ask(&mut ana, false);
        let again = ask(&mut ana, true);
        for p in [&mut bo, &mut bo2] {
            p.takes(&g, &[withdrawn.clone(), again.clone()]);
            let now = p.core.take_on_asked(&g).expect("asked anew");
            assert_ne!(now, first);
        }
    }

    /// `profiles.md#group`, "Handing a group on", and `spaces.md#following`,
    /// "Handed on": Bo makes a group from Ana's, Ana's device checks it and
    /// hands the group on to it, and Cy is asked, joining it as any offer.
    #[test]
    fn a_group_handed_on_is_offered_and_joined() {
        let ([mut ana, mut bo, mut cy], g) = family();
        let stores = [(); 3].map(|_| cardinal_blob::MemStore::new());
        // Only a member who is not its owner makes one, naming its owner.
        assert!(ana
            .core
            .make_handed(&stores[0], &g, &[(bo.id(), WRITER)])
            .is_err());
        assert!(bo
            .core
            .make_handed(&stores[1], &g, &[(cy.id(), WRITER)])
            .is_err());
        let named = [(ana.id(), ADMIN), (cy.id(), WRITER)];
        let (s, genesis) = bo.core.make_handed(&stores[1], &g, &named).unwrap();
        // Nothing ends: Bo's device holds the old group as it was.
        assert!(!bo.space(&g).ended() && !bo.holds(&s));
        assert!(bo.core.hand_on_offers(&g).is_empty(), "not his to hand on");
        // Ana's device finds it in the group's set, and hands it on.
        ana.takes(&g, &[genesis]);
        assert_eq!(ana.core.hand_on_offers(&g), [(s, bo.id())]);
        let done = ana.core.hand_on(&stores[0], &g, &s).unwrap();
        assert_eq!(done.new, s);
        assert!(done.left_out.is_empty());
        assert!(ana.space(&g).ended());
        // Her device holds it, she is in it as an admin, and it is offered
        // to her as to everyone (D311): she joins it or declines it.
        assert!(ana.holds(&s) && !ana.core.is_joined(&s));
        assert_eq!(ana.space(&s).owner(), Some(bo.id()));
        assert_eq!(ana.role(&s, &ana), Some(ADMIN));
        let hers = ana.core.offered_successor(&s).expect("offered to her too");
        assert_eq!(hers.why, super::succession::Offered::HandedOn);
        assert_eq!((hers.old, hers.to), (g, Some(bo.id())));
        assert!(ana.core.hand_on(&stores[0], &g, &s).is_err());
        // Bo's device follows what he made, on its own.
        bo.syncs(&ana, &g, &stores[1]);
        assert!(bo.holds(&s) && bo.core.is_joined(&s));
        assert!(bo.core.offered_successor(&s).is_none());
        assert_eq!(bo.said(&s), ["hello from ana", "hi", "hi"]);
        // Cy's device checks it, holds it, and asks: an offer, not joined.
        cy.syncs(&ana, &g, &stores[2]);
        assert!(cy.holds(&s));
        assert!(!cy.core.is_joined(&s));
        let offered = cy.core.offered_successor(&s).unwrap();
        assert_eq!(offered.old, g);
        assert_eq!(offered.why, super::succession::Offered::HandedOn);
        assert_eq!(offered.from, Some(ana.id()));
        assert_eq!(offered.to, Some(bo.id()));
        let listed = crate::groups::list_of(&cy.core);
        assert!(listed.groups.iter().all(|x| x.group != s && x.group != g));
        let offer = listed.offers.iter().find(|o| o.group == s).unwrap();
        assert_eq!(offer.name, "Family");
        // the offer says it was handed on, and in place of which group
        // (interface round of 2026-12-09), typed and by name alike
        assert_eq!(offer.was, Some(g));
        let handed = offer.handed_on.clone().unwrap();
        assert!(handed.contains(" handed Family to "), "{handed}");
        let by_name = crate::groups::list_of_by_name(&cy.core);
        assert_eq!(by_name["offers"][0]["handed_on"], handed.as_str());
        assert_eq!(by_name["offers"][0]["was"], hex::encode(g));
        // Joining it is the account's node taking the old one's place.
        let acc = cy.core.account_id().unwrap();
        let ops = cy.core.joining_ops(&s, "Family");
        cy.core.write_entry(&acc, ops).unwrap();
        assert!(cy.core.is_joined(&s));
        assert!(cy.core.offered_successor(&s).is_none());
        let acc_state = cy.space(&acc).state();
        assert_eq!(account::followed_from(acc_state, &g), [s]);
        let listed = crate::groups::list_of(&cy.core);
        assert!(listed.groups.iter().any(|x| x.group == s));
        assert!(listed.offers.is_empty());
        // a group of any other kind says nothing of it
        let other = listed.groups.iter().find(|x| x.group == s).unwrap();
        assert_eq!(other.moved_by_frozen, None);
    }

    /// `spaces.md#following`, "A frozen owner": a succession written by an
    /// owner this device knows to be frozen is not followed on its own but
    /// shown as a space handed on, which the person may decline; a device
    /// that had followed already stays where it is, and tells its person.
    #[test]
    fn a_frozen_owners_succession_is_offered_and_one_followed_is_told() {
        let ([mut ana, mut bo, mut cy], g) = family();
        let stores = [(); 3].map(|_| cardinal_blob::MemStore::new());
        let named = [(bo.id(), WRITER), (cy.id(), WRITER)];
        let s = ana.core.succeed(&stores[0], &g, &named).unwrap().new;
        // Cy follows before he hears of the freeze; Bo after.
        cy.syncs(&ana, &g, &stores[2]);
        assert!(cy.holds(&s) && cy.core.is_joined(&s));
        assert!(!cy.core.moved_by_frozen(&s));
        let frozen = ana.recovers_twice();
        assert!(bo.core.ingest_other(ana.id(), &frozen).unwrap());
        assert!(cy.core.ingest_other(ana.id(), &frozen).unwrap());
        cy.core.follow(&stores[2]);
        assert!(cy.holds(&s) && cy.core.is_joined(&s), "it stays");
        assert!(cy.core.moved_by_frozen(&s), "and tells");
        // `groups` tells it (interface round of 2026-12-09)
        let listed = crate::groups::list_of(&cy.core);
        let x = listed.groups.iter().find(|x| x.group == s).unwrap();
        assert_eq!(x.moved_by_frozen, Some(true));
        let by_name = crate::groups::list_of_by_name(&cy.core);
        assert_eq!(by_name["groups"][0]["moved_by_frozen"], true);
        bo.syncs(&ana, &g, &stores[1]);
        assert!(bo.holds(&s));
        assert!(!bo.core.is_joined(&s));
        let offered = bo.core.offered_successor(&s).unwrap();
        assert_eq!(offered.why, super::succession::Offered::FrozenOwner);
        let listed = crate::groups::list_of(&bo.core);
        assert!(listed.offers.iter().any(|o| o.group == s));
        let offer = listed.offers.iter().find(|o| o.group == s).unwrap();
        let handed = offer.handed_on.clone().unwrap();
        // in the words of clients.md's row for the group joined
        assert!(
            handed.ends_with(" moved Family here, and can no longer be trusted"),
            "{handed}"
        );

        assert_eq!(offer.was, Some(g));
        // He declines it, and it is offered no more.
        let acc = bo.core.account_id().unwrap();
        let no = account::create_declined(&s, "Family");
        bo.core.write_entry(&acc, vec![no]).unwrap();
        assert!(bo.core.offered_successor(&s).is_none());
        let listed = crate::groups::list_of(&bo.core);
        assert!(listed.offers.is_empty() && listed.groups.is_empty());
        bo.core.follow(&stores[1]);
        assert!(!bo.core.is_joined(&s));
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

    /// D212: a removed device's work is the person's to review, space by
    /// space; nothing is kept until they say so. Their "keep all" keeps the
    /// leave the lost device wrote, in a `keep` marked reviewed, and the
    /// space is reviewed: listed no more, so once is enough.
    #[test]
    fn a_review_keeps_a_removed_keys_leave_on_the_persons_word() {
        let (mut ana, mut dee, g, _) = left_from_a_device_since_removed();
        let waiting = dee.core.to_review();
        assert_eq!(waiting.len(), 1, "{waiting:?}");
        assert_eq!(waiting[0].0, g);
        let leave = waiting[0].1.clone();
        assert_eq!(leave.len(), 1);
        assert!(dee.core.awaits_review(&g, &leave[0]));
        // nothing is kept by asking
        assert!(!dee.space(&g).has_left(&dee.id()));
        let (written, kept) = dee.core.review_keep(&g, &[]).unwrap();
        assert_eq!((written.len(), kept), (1, 1));
        assert!(dee.space(&g).has_left(&dee.id()));
        ana.takes(&g, &[written[0].1.clone()]);
        assert!(ana.space(&g).has_left(&dee.id()));
        assert!(!ana.core.shares(&dee.id(), &g));
        assert!(dee.core.to_review().is_empty());
        assert!(dee.core.review_keep(&g, &[]).is_err(), "once is enough");
    }

    /// D243 (`spaces.md#after-a-loss-the-person-reviews-each-space`): how
    /// many spaces wait for review is the same on every device of the
    /// person, and a review written on one is none waiting on the others
    /// once its `keep` comes.
    #[test]
    fn every_device_of_the_person_counts_the_reviews_waiting() {
        let (_ana, mut dee, g, _) = left_from_a_device_since_removed();
        let mut other = dee.second_device();
        other.takes(&g, &dee.all_of(&g));
        assert_eq!(dee.core.to_review().len(), 1);
        assert_eq!(other.core.to_review().len(), 1, "on the other device too");
        let (written, _) = dee.core.review_keep(&g, &[]).unwrap();
        assert!(dee.core.to_review().is_empty());
        assert_eq!(other.core.to_review().len(), 1, "until the keep comes");
        other.takes(&g, &[written[0].1.clone()]);
        assert!(other.core.to_review().is_empty());
    }

    /// D212, "not me from here": the person marks the leave as not theirs.
    /// The review is written all the same, keeping nothing, marked
    /// reviewed: the space is reviewed, and the leave stays out, for Ana
    /// too, who is told it was not Dee's. An entry not awaiting review there
    /// cannot be marked.
    #[test]
    fn a_review_leaves_out_what_the_person_marks_not_theirs() {
        let (mut ana, mut dee, g, lost) = left_from_a_device_since_removed();
        let leave = dee.core.to_review()[0].1[0];
        assert!(dee.core.review_keep(&g, &[g]).is_err());
        let (written, kept) = dee.core.review_keep(&g, &[leave]).unwrap();
        assert_eq!((written.len(), kept), (1, 0));
        assert!(!dee.space(&g).has_left(&dee.id()));
        assert!(dee.core.to_review().is_empty());
        ana.takes(&g, &[written[0].1.clone()]);
        assert!(!ana.space(&g).has_left(&dee.id()));
        let reviewed = ana.space(&g).reviewed_keys(&dee.id());
        let signer = ana.space(&g).dag().get(&leave).unwrap().signer();
        assert!(reviewed.contains(&signer));
        assert_ne!(signer, [0; 32]);
        let _ = lost;
    }

    /// D212 and `spaces.md#a-succession-by-a-device-that-is-later-removed`:
    /// a review the person wrote before losing the device that wrote it is
    /// their work, and after a recovery by guardians the new device writes
    /// the same `keep` again, marked reviewed as it was: the space is not
    /// asked about again, and what the review kept stands.
    #[test]
    fn a_review_before_the_loss_is_written_again_marked_reviewed() {
        let (_ana, mut dee, g, lost) = left_from_a_device_since_removed();
        dee.core.review_keep(&g, &[]).unwrap();
        assert!(dee.space(&g).has_left(&dee.id()));
        let (g1, g2) = (Person::new(), Person::new());
        let (mut new, _) = recovered_device(&dee, [&g1, &g2]);
        new.takes(&g, &dee.all_of(&g));
        assert!(!new.space(&g).has_left(&dee.id()), "nothing kept yet");
        let removed = [dee.core.keys.key(), lost];
        let written = new.core.keep_earlier_keeps(&removed).unwrap();
        assert_eq!(written.len(), 1);
        assert!(new.space(&g).has_left(&dee.id()));
        let signer = {
            let sp = new.space(&g);
            let leave = sp.leaves_of(&dee.id())[0];
            sp.dag().get(&leave).unwrap().signer()
        };
        assert!(new.space(&g).reviewed_keys(&dee.id()).contains(&signer));
        assert!(
            new.core.keep_earlier_keeps(&removed).unwrap().is_empty(),
            "once"
        );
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
                glog.append(&g.root, vec![op]).unwrap();
                for e in glog.entries().cloned().collect::<Vec<_>>() {
                    let _ = log.attach(e);
                }
            }
        }
        assert!(log.state().in_effect.contains(&decision), "not in effect");
        let new = DeviceKeys::generate();
        log.add_key(
            &new_root,
            &new.request(&log.id(), Power::Admin).unwrap(),
            None,
        )
        .unwrap();
        log.list_space_key(&new).unwrap();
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
                glog.append(&g.root, vec![op]).unwrap();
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
        let request = core.keys.device.request(&log.id(), Power::Admin).unwrap();
        log.add_key(&new_root, &request, enc).unwrap();
        // and it lists its space key, as any device added does (D187)
        log.list_space_key(&core.keys.device).unwrap();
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

    /// Ana takes Cy out of a group on her phone, and her laptop follows and
    /// vouches for it; she loses both, and her guardians recover her. Where
    /// `thief`, the phone, a thief's, also writes keeps of its own work in
    /// both spaces. The group and its successor, and who is left: the new
    /// device, holding both and the account, Bo, and Cy's id.
    fn a_change_and_a_recovery(
        thief: bool,
        store: &cardinal_blob::MemStore,
    ) -> (Person, Person, [u8; 32], SpaceId, SpaceId, [KeyId; 2]) {
        let ([mut ana, mut bo, cy], g) = family();
        ana.lists(&g);
        let mut laptop = ana.second_device();
        bo.core.ingest_other(ana.id(), &ana.log()).unwrap();
        laptop.takes(&g, &ana.all_of(&g));
        let s = ana
            .core
            .succeed(store, &g, &[(bo.id(), WRITER)])
            .unwrap()
            .new;
        laptop.syncs(&ana, &g, store);
        assert!(laptop.holds(&s), "the laptop follows");
        // nobody is asked: it vouched for both by itself
        assert!(laptop.core.moves_to_confirm(&s).is_empty());
        let succeed = laptop.core.own_ends(&g)[0].entry;
        assert!(!laptop.space(&g).not_yet_witnessed(&succeed));
        assert!(!laptop.space(&s).not_yet_witnessed(&s));
        if thief {
            // a keep names the space key it keeps (D187)
            let phone = ana.core.keys.space_key();
            for (space, listed) in [(g, vec![]), (g, vec![succeed]), (s, vec![]), (s, vec![s])] {
                let ident = ana.core.identity.as_ref().unwrap();
                let h = ana.core.spaces.get_mut(&space).unwrap();
                h.write_keeps(ident, &ana.core.keys, vec![SpaceOp::keep(phone, &listed)])
                    .unwrap();
            }
            bo.syncs(&ana, &s, store);
        }
        bo.syncs(&ana, &g, store);
        bo.syncs(&laptop, &g, store);
        bo.syncs(&laptop, &s, store);
        assert_eq!(bo.core.current(&g), s);
        bo.says(&s, "a year of messages");
        let lost = [ana.core.keys.key(), laptop.core.keys.key()];
        let (g1, g2) = (Person::new(), Person::new());
        let (mut new, log) = recovered_device(&ana, [&g1, &g2]);
        bo.core.ingest_other(ana.id(), &log).unwrap();
        bo.core.follow(store);
        // both keys gone, nothing vouches for it now
        assert!(!bo.space(&g).ended(), "the old group stands meanwhile");
        let acc = ana.core.account_id().unwrap();
        new.takes(&acc, &ana.all_of(&acc));
        new.core.keep_account_back().unwrap();
        new.takes(&g, &bo.set_of(&g));
        new.takes(&s, &bo.set_of(&s));
        new.syncs(&bo, &g, store);
        let listed = new.core.listed_in_account();
        for (space, bytes) in new.core.keep_geneses(&listed) {
            bo.takes(&space, &[bytes]);
        }
        assert!(new.core.keep_earlier_keeps(&lost).unwrap().is_empty());
        (new, bo, cy.id(), g, s, lost)
    }

    /// Ana takes Cy out of a group on her phone, her laptop vouches for it,
    /// her tablet follows, and Bo writes on. The phone and the laptop are
    /// then lost at once, before the tablet could vouch: the tablet, which
    /// has both spaces open, and as [`a_change_and_a_recovery`] gives the
    /// rest.
    fn a_change_nothing_vouches_for(
        store: &cardinal_blob::MemStore,
    ) -> (Person, Person, [u8; 32], SpaceId, SpaceId, [KeyId; 2]) {
        a_change_nothing_vouches_for_after(store, None, false)
    }

    /// [`a_change_nothing_vouches_for`], the phone having `said` something
    /// before it, and Bo having shown a [`photo`] after it where `shown`.
    fn a_change_nothing_vouches_for_after(
        store: &cardinal_blob::MemStore,
        said: Option<&str>,
        shown: bool,
    ) -> (Person, Person, [u8; 32], SpaceId, SpaceId, [KeyId; 2]) {
        let ([mut phone, mut bo, cy], g) = family();
        let mut laptop = phone.second_device();
        let mut tablet = phone.second_device();
        laptop.core.ingest_identity(&phone.log(), None).unwrap();
        bo.core.ingest_other(phone.id(), &phone.log()).unwrap();
        tablet.takes(&g, &phone.all_of(&g));
        tablet.lists(&g);
        // which vouches for the group itself
        let word = tablet.says(&g, "from the tablet");
        phone.takes(&g, &[word]);
        laptop.takes(&g, &phone.all_of(&g));
        if let Some(text) = said {
            phone.says(&g, text);
        }
        let left = [(bo.id(), WRITER)];
        let s = phone.core.succeed(store, &g, &left).unwrap().new;
        laptop.syncs(&phone, &g, store);
        // both halves are vouched for as the tablet follows
        tablet.takes(&s, &laptop.set_of(&s));
        tablet.syncs(&laptop, &g, store);
        assert!(tablet.holds(&s));
        bo.syncs(&laptop, &g, store);
        bo.syncs(&laptop, &s, store);
        bo.says(&s, "a year of messages");
        if shown {
            bo.shows(&s, 7);
        }
        tablet.syncs(&bo, &s, store);
        let lost = [phone.core.keys.key(), laptop.core.keys.key()];
        for key in &lost {
            loses(&mut tablet, key);
        }
        bo.core.ingest_other(tablet.id(), &tablet.log()).unwrap();
        tablet.core.follow(store);
        bo.core.follow(store);
        assert!(!tablet.space(&g).ended() && !bo.space(&g).ended());
        (tablet, bo, cy.id(), g, s, lost)
    }

    /// Whether the change that took `cy` out of `g` stands on `p`'s device,
    /// with `s` in its place.
    fn change_stands(p: &Person, g: &SpaceId, s: &SpaceId, cy: &[u8; 32]) -> bool {
        p.space(g).ended()
            && p.core.current(g) == *s
            && p.space(s).role_of(cy).is_none()
            && p.space(s).owner().is_some()
    }

    /// What `groups` says of the one change that did not stand in `g`.
    fn fell_in(p: &Person, g: &SpaceId) -> crate::api::GroupChange {
        let all = crate::groups::list_of(&p.core).groups;
        let one = all.iter().find(|x| x.group == *g).expect("listed");
        assert_eq!(one.did_not_stand_changes.len(), 1);
        // and by name alike
        let by_name = crate::groups::list_of_by_name(&p.core);
        let mut groups = by_name["groups"].as_array().unwrap().iter();
        let named = groups.find(|x| x["group"] == hex::encode(g)).unwrap();
        let named = &named["did_not_stand_changes"][0];
        let c = one.did_not_stand_changes[0].clone();
        assert_eq!(named["waits"], serde_json::json!(c.waits));
        assert_eq!(named["id"], serde_json::json!(c.id.map(hex::encode)));
        c
    }

    /// D334 (`spaces.md#a-succession-by-a-device-that-is-later-removed`,
    /// "What nothing vouched for waits for the review"): after a recovery,
    /// which keeps none of the person's keys, a group change waits for
    /// their review, listed first with what it did. "Keep all" there keeps
    /// it, in both spaces at once, and what the members wrote since counts
    /// again. It is then listed to undo. A thief's keeps of its own work
    /// change nothing.
    #[test]
    fn a_change_waits_for_the_review_after_a_recovery_and_keep_all_keeps_it() {
        for thief in [false, true] {
            let store = cardinal_blob::MemStore::new();
            let (mut new, mut bo, cy, g, s, lost) = a_change_and_a_recovery(thief, &store);
            assert!(!change_stands(&new, &g, &s, &cy));
            assert!(new.core.standing_changes_of(&lost).is_empty());
            let fell = fell_in(&new, &g);
            assert_eq!((fell.lost, fell.waits), (Some(true), Some(true)));
            assert_eq!(fell.taken_out, ["Cy"]);
            let waiting = new.core.to_review();
            assert_eq!(waiting[0].0, g, "first: its members wait");
            let changes = crate::groups::changes_awaiting(&new.core, &g);
            assert_eq!(changes.len(), 1);
            assert_eq!(changes[0].taken_out, ["Cy"]);
            assert_eq!((changes[0].group, changes[0].to), (Some(g), Some(s)));
            assert!(changes[0].handed_to.is_none());
            // the new device cannot open the successor before the group
            // leads to it: it keeps the other half as it follows
            let (written, _) = new.core.review_keep(&g, &[]).unwrap();
            assert!(written.iter().all(|(space, _)| *space == g));
            for (space, bytes) in written {
                bo.takes(&space, &[bytes]);
            }
            for (space, all) in new.core.follow(&store) {
                assert_eq!(space, s);
                bo.takes(&space, &all);
            }
            bo.core.follow(&store);
            assert!(change_stands(&new, &g, &s, &cy));
            assert!(change_stands(&bo, &g, &s, &cy));
            assert!(bo.said(&s).contains(&"a year of messages".to_owned()));
            assert!(new.said(&s).contains(&"a year of messages".to_owned()));
            // told no more as one that did not stand, and listed to undo
            let news = new.core.succession_news(&g).1;
            assert!(news.is_empty(), "{news:?}");
            assert_eq!(new.core.standing_changes_of(&lost), [(g, s)]);
            assert!(new.core.moves_awaiting(&g).is_empty());
            // the new device's own entries vouch from now on: nothing is
            // written again
            assert!(new.core.follow(&store).is_empty());
        }
    }

    /// D334: "Not me from here" on the change leaves it out as one thing:
    /// the old group stands, and its successor awaits no review of its own.
    #[test]
    fn a_change_the_person_did_not_make_is_left_out_whole() {
        let store = cardinal_blob::MemStore::new();
        let (mut new, mut bo, cy, g, s, lost) = a_change_nothing_vouches_for(&store);
        let succeed = new.core.moves_awaiting(&g)[0].entry;
        assert!(new.core.awaits_review(&s, &s), "its genesis waits with it");
        let (written, _) = new.core.review_keep(&g, &[succeed]).unwrap();
        assert!(written.iter().all(|(space, _)| *space == g));
        for (space, bytes) in written {
            bo.takes(&space, &[bytes]);
        }
        new.core.follow(&store);
        bo.core.follow(&store);
        for p in [&new, &bo] {
            assert!(!change_stands(p, &g, &s, &cy));
            assert!(p.space(&g).role_of(&cy).is_some(), "Cy is in it");
            assert_eq!(p.core.current(&s), g);
        }
        assert!(!new.core.awaits_review(&s, &s));
        assert!(new.core.to_review().iter().all(|(x, _)| *x != s));
        // nor does it on Bo's device, which goes by the same (D340)
        for p in [&new, &bo] {
            assert!(p.photos(&s).1.is_empty(), "{:?}", p.photos(&s));
        }
        assert!(new.core.review_keep(&s, &[]).is_err());
        assert!(new.core.standing_changes_of(&lost).is_empty());
        let fell = fell_in(&new, &g);
        assert_eq!((fell.lost, fell.waits), (Some(true), Some(false)));
    }

    /// What Bo wrote in a successor that waits for Ana's review, and then
    /// does not count, is counted for him alone, and sent again once he says
    /// so. A photo of his there is live on his device until then. Where she keeps it after that, it is there once.
    #[test]
    fn work_in_a_successor_that_does_not_count_is_its_authors_to_send_again() {
        for waits in [true, false] {
            let store = cardinal_blob::MemStore::new();
            let (mut new, mut bo, _, g, s, _) =
                a_change_nothing_vouches_for_after(&store, None, true);
            let live = |p: &Person, sp: &SpaceId| p.photos(sp).0.contains(&7);
            let counts = |p: &Person| (p.core.held_back(&g), p.core.not_sendable(&g));
            assert_eq!(counts(&bo), (2, 0));
            assert_eq!(counts(&new), (0, 0));
            assert!(live(&bo, &s));
            if !waits {
                let succeed = new.core.moves_awaiting(&g)[0].entry;
                let (written, _) = new.core.review_keep(&g, &[succeed]).unwrap();
                for (space, bytes) in written {
                    bo.takes(&space, &[bytes]);
                }
                bo.core.follow(&store);
                assert_eq!(counts(&bo), (2, 0));
                assert!(live(&bo, &s));
                assert!(!live(&new, &s), "it is Bo's to send");
            }
            assert_eq!(bo.core.send_again(&g).unwrap().len(), 2);
            assert!(live(&bo, &g));
            assert_eq!(counts(&bo), (0, 0));
            let n = |p: &Person, sp: &SpaceId| {
                let all = p.said(sp);
                all.iter().filter(|m| *m == "a year of messages").count()
            };
            assert_eq!(n(&bo, &g), 1);
            bo.core.follow(&store);
            assert!(bo.core.send_again(&g).unwrap().is_empty());
            if !waits {
                assert!(!live(&bo, &s), "live where it was sent");
            }
            if waits {
                // and it was Ana after all: the group goes on, with what he
                // wrote there, and not what he sent again as well
                new.takes(&g, &bo.set_of(&g));
                let (written, _) = new.core.review_keep(&g, &[]).unwrap();
                for (space, bytes) in written {
                    bo.takes(&space, &[bytes]);
                }
                bo.core.follow(&store);
                assert_eq!(bo.core.current(&g), s);
                assert_eq!(n(&bo, &s), 1);
                assert_eq!((bo.core.held_back(&s), bo.core.not_sendable(&s)), (0, 0));
            }
        }
    }

    /// D334: keeping anything written after the change keeps it too: the
    /// review of the successor, answered first, keeps the `succeed` in the
    /// old group.
    #[test]
    fn keeping_what_came_after_a_change_keeps_the_change() {
        let store = cardinal_blob::MemStore::new();
        let (mut new, mut bo, cy, g, s, _) = a_change_nothing_vouches_for(&store);
        let (written, _) = new.core.review_keep(&s, &[]).unwrap();
        let spaces: Vec<SpaceId> = written.iter().map(|(s, _)| *s).collect();
        assert_eq!(spaces, [s, g], "one keep in each, at once");
        // the old group's own review is still the person's to give
        for (space, bytes) in written {
            bo.takes(&space, &[bytes]);
        }
        new.core.follow(&store);
        bo.core.follow(&store);
        assert!(change_stands(&new, &g, &s, &cy));
        assert!(change_stands(&bo, &g, &s, &cy));
    }

    /// The entry that begins an epoch is too long to push, so a member can
    /// be sent what was written under it first: they ask whoever sent it
    /// for the rest at once, and once for each.
    #[test]
    fn an_entry_under_an_epoch_not_here_yet_is_asked_about() {
        let ([mut ana, bo, mut cy], g) = family();
        cy.takes(&g, &bo.all_of(&g));
        let everyone = [ana.enc(), bo.enc(), cy.enc()];
        let begun = ana.begins_an_epoch(&g, &everyone);
        let after = ana.says(&g, "under the new key");
        let one = std::slice::from_ref(&after);
        let out = cy.core.ingest_space(g, one).unwrap();
        assert!(out.new == 1 && out.complete == 0 && out.missing_parents);
        // the same again is nothing new
        assert!(!cy.core.ingest_space(g, one).unwrap().missing_parents);
        let out = cy.core.ingest_space(g, &[begun]).unwrap();
        assert!(!out.missing_parents);
        assert!(cy.said(&g).contains(&"under the new key".to_owned()));
    }

    // ---- what others rest on, kept at once (D338) ----

    /// Ana's phone started a group with Bo and Cy, and added Dee since. Her
    /// laptop holds it all and wrote nothing there.
    fn a_group_only_the_phone_wrote_in() -> ([Person; 5], SpaceId) {
        let ([mut phone, mut bo, mut cy], g) = family();
        let mut dee = Person::new();
        phone.lists(&g);
        phone.meets(&dee);
        phone
            .core
            .add_to_group(&g, &[(dee.id(), "Dee".into())])
            .unwrap();
        phone.says(&g, "welcome, dee");
        let mut laptop = phone.second_device();
        for p in [&mut bo, &mut cy, &mut dee] {
            p.meets(&phone);
        }
        for (i, j) in [(0, 1), (0, 2), (1, 0), (1, 2), (2, 0), (2, 1)] {
            let all = [bo.log(), cy.log(), dee.log()];
            let ids = [bo.id(), cy.id(), dee.id()];
            let who = [&mut bo, &mut cy, &mut dee];
            who.into_iter()
                .nth(i)
                .unwrap()
                .core
                .ingest_other(ids[j], &all[j])
                .unwrap();
        }
        let all = phone.all_of(&g);
        for p in [&mut laptop, &mut bo, &mut cy, &mut dee] {
            p.takes(&g, &all);
        }
        let hi = dee.says(&g, "hi from dee");
        for p in [&mut phone, &mut laptop, &mut bo, &mut cy] {
            p.takes(&g, std::slice::from_ref(&hi));
        }
        laptop.held_a_while();
        ([phone, laptop, bo, cy, dee], g)
    }

    impl Person {
        /// As if every space here had been held since before this run.
        fn held_a_while(&mut self) {
            for h in self.core.spaces.values_mut() {
                h.first_came = None;
            }
        }

        /// What [`Core::keep_for_others`] writes in `g`.
        fn keeps_for_others(&mut self, g: &SpaceId, gone: &mut Gone) -> Vec<Vec<u8>> {
            let written = self.core.keep_for_others(gone).into_iter();
            written.filter(|(s, _)| s == g).map(|(_, b)| b).collect()
        }

        /// Takes in what changed in the identity log of `of`.
        fn hears(&mut self, of: &Person) {
            if self.id() == of.id() {
                self.core.ingest_identity(&of.log(), None).unwrap();
            } else {
                self.core.ingest_other(of.id(), &of.log()).unwrap();
            }
        }
    }

    /// D338, the case it is for: the phone is lost, and nothing vouched for
    /// what it wrote. The group goes on for everyone, with everyone the
    /// phone added; what Ana said waits for her review. Who has the phone
    /// adds someone after, and it does not count.
    #[test]
    fn a_group_goes_on_when_the_phone_that_started_it_is_lost() {
        let ([mut phone, mut laptop, mut bo, cy, dee], g) = a_group_only_the_phone_wrote_in();
        let key = phone.core.keys.key();
        loses(&mut laptop, &key);
        bo.hears(&laptop);
        assert!(bo.space(&g).members().is_empty(), "nothing holds it up");
        // whoever was in it is still heard on it, since one of them has what
        // makes it stand again, and nobody else is
        let eve = Person::new();
        for who in [&laptop, &cy, &dee] {
            assert!(bo.core.shares(&who.id(), &g));
        }
        assert!(!bo.core.shares(&eve.id(), &g));
        let mut gone = Gone::default();
        let kept = laptop.keeps_for_others(&g, &mut gone);
        assert_eq!(kept.len(), 1, "one entry");
        bo.takes(&g, &kept);
        for who in [&laptop, &bo] {
            assert_eq!(who.role(&g, &laptop), Some(OWNER));
            for m in [&bo, &cy, &dee] {
                assert_eq!(who.role(&g, m), Some(WRITER));
            }
            let mut said = who.said(&g);
            said.sort();
            assert_eq!(said, ["hi", "hi", "hi from dee"]);
        }
        // both can write in it as before
        let on = bo.says(&g, "still here");
        laptop.takes(&g, &[on]);
        assert!(laptop.said(&g).contains(&"still here".to_owned()));

        // each is listed, with what they may do, by the phone
        let listed = laptop.core.kept_members(&[key]);
        let mut who: Vec<[u8; 32]> = listed.iter().map(|m| m.who).collect();
        who.sort();
        let mut want = vec![bo.id(), cy.id(), dee.id()];
        want.sort();
        assert_eq!(who, want);
        assert!(listed
            .iter()
            .all(|m| m.space == g && m.role == WRITER && m.device == key));
        assert!(laptop
            .core
            .kept_members(&[laptop.core.keys.key()])
            .is_empty());

        // whoever has the phone goes on from where it was
        let mal = Person::new();
        phone.meets(&mal);
        let late = phone
            .core
            .write_entry(&g, vec![SpaceOp::add_member(mal.id(), ADMIN)])
            .unwrap()
            .1;
        laptop.takes(&g, std::slice::from_ref(&late));
        assert!(laptop.keeps_for_others(&g, &mut gone).is_empty(), "once");
        assert_eq!(laptop.role(&g, &mal), None);
        // nor after a restart, which reads what was gone through
        laptop.held_a_while();
        assert!(laptop.keeps_for_others(&g, &mut gone).is_empty());
        assert_eq!(laptop.role(&g, &mal), None);
    }

    /// D338: an entry that adds someone and says anything more waits for
    /// the review, as does one that adds nobody.
    #[test]
    fn an_addition_that_says_more_waits_for_the_review() {
        let ([mut phone, mut laptop, ..], g) = a_group_only_the_phone_wrote_in();
        let (eve, fay) = (Person::new(), Person::new());
        let c = relationship::conversation(phone.space(&g)).unwrap();
        let message = relationship::create_message(c, "and eve");
        for ops in [
            vec![SpaceOp::add_member(eve.id(), WRITER), message],
            vec![
                SpaceOp::add_member(fay.id(), READER),
                group::create_member(&fay.id(), "Fay", true),
            ],
            // naming someone else than whom it adds
            vec![
                SpaceOp::add_member(eve.id(), WRITER),
                group::create_member(&fay.id(), "Eve", true),
            ],
        ] {
            let (_, bytes) = phone.core.write_entry(&g, ops).unwrap();
            laptop.takes(&g, &[bytes]);
        }
        assert_eq!(laptop.role(&g, &eve), Some(WRITER));
        loses(&mut laptop, &phone.core.keys.key());
        assert_eq!(laptop.keeps_for_others(&g, &mut Gone::default()).len(), 1);
        assert_eq!(laptop.role(&g, &eve), None);
        assert_eq!(laptop.role(&g, &fay), Some(READER));
    }

    /// D338, "When": another device of hers does it as it learns of the
    /// removal, unless a `keep` like it is there already, and does not
    /// where she has reviewed the space.
    #[test]
    fn another_device_keeps_what_others_need_unless_it_is_done() {
        for (kept, reviewed) in [(false, false), (true, false), (false, true)] {
            let ([mut phone, mut laptop, _, mut cy, dee], g) = a_group_only_the_phone_wrote_in();
            let mut tablet = phone.second_device();
            tablet.takes(&g, &phone.all_of(&g));
            laptop.hears(&phone);
            tablet.held_a_while();
            loses(&mut laptop, &phone.core.keys.key());
            if kept {
                let bytes = laptop.keeps_for_others(&g, &mut Gone::default());
                tablet.hears(&laptop);
                tablet.takes(&g, &bytes);
            } else if reviewed {
                // nothing there was hers: dee among it
                let first = laptop.space(&g).dag().log_order()[1];
                let (written, _) = laptop.core.review_keep(&g, &[first]).unwrap();
                tablet.hears(&laptop);
                for (space, bytes) in written {
                    tablet.takes(&space, &[bytes]);
                }
                assert_eq!(tablet.role(&g, &dee), None);
                // and nobody waits for a keep that will not come
                cy.hears(&laptop);
                cy.takes(&g, &laptop.set_of(&g));
                assert!(!cy.core.shares(&dee.id(), &g));
            } else {
                tablet.hears(&laptop);
            }
            let wrote = tablet.keeps_for_others(&g, &mut Gone::default());
            assert_eq!(wrote.is_empty(), kept || reviewed, "{kept} {reviewed}");
            assert_eq!(tablet.role(&g, &dee).is_some(), !reviewed);
        }
    }

    /// D338: a space first held after the removal is gone through as it
    /// arrives, in as many pieces as it takes, and only where the account
    /// lists it; what comes once it has arrived waits for the review.
    #[test]
    fn a_space_first_held_later_is_gone_through_as_it_arrives() {
        for listed in [true, false] {
            let ([mut phone, _, bo, _, dee], g) = a_group_only_the_phone_wrote_in();
            let mut tablet = phone.second_device();
            // as pairing does, which vouches for the account before it
            tablet.lists(&[9; 32]);
            if !listed {
                let acc = tablet.core.account_id().unwrap();
                let nodes = {
                    let st = tablet.space(&acc).state();
                    account::space_nodes(st, &g)
                };
                let ops = nodes.into_iter().map(SpaceOp::delete).collect();
                tablet.core.write_entry(&acc, ops).unwrap();
            }
            loses(&mut tablet, &phone.core.keys.key());
            let mut gone = Gone::default();
            tablet.core.keep_for_others(&mut gone);
            let all = bo.all_of(&g);
            for piece in all.chunks(2) {
                tablet.takes(&g, piece);
                tablet.keeps_for_others(&g, &mut gone);
            }
            assert_eq!(tablet.role(&g, &dee).is_some(), listed);
            // it has arrived
            let long_ago = std::time::Instant::now().checked_sub(ARRIVING_FOR);
            let h = tablet.core.spaces.get_mut(&g).unwrap();
            h.first_came = Some(long_ago.unwrap());
            let mal = Person::new();
            let (_, late) = phone
                .core
                .write_entry(&g, vec![SpaceOp::add_member(mal.id(), ADMIN)])
                .unwrap();
            tablet.takes(&g, &[late]);
            assert!(tablet.keeps_for_others(&g, &mut gone).is_empty());
            assert_eq!(tablet.role(&g, &mal), None);
        }
    }

    /// D338 after a recovery by guardians: every device is gone, and the
    /// group goes on with whoever was added since it began.
    #[test]
    fn a_recovery_keeps_the_members_too() {
        let ([ana, _, mut bo, _, dee], g) = a_group_only_the_phone_wrote_in();
        let (g1, g2) = (Person::new(), Person::new());
        let (mut new, log) = recovered_device(&ana, [&g1, &g2]);
        bo.core.ingest_other(ana.id(), &log).unwrap();
        assert!(bo.space(&g).members().is_empty());
        let acc = ana.core.account_id().unwrap();
        new.takes(&acc, &ana.all_of(&acc));
        new.core.keep_account_back().unwrap();
        for p in [&bo, &dee] {
            new.meets(p);
        }
        new.takes(&g, &bo.set_of(&g));
        let mut gone = Gone::default();
        let kept = new.keeps_for_others(&g, &mut gone);
        bo.takes(&g, &kept);
        for who in [&new, &bo] {
            assert_eq!(who.role(&g, &dee), Some(WRITER));
            assert!(!who.said(&g).contains(&"welcome, dee".to_owned()));
        }
        let lost = [ana.core.keys.key()];
        assert!(new
            .core
            .kept_members(&lost)
            .iter()
            .any(|m| m.who == dee.id()));
    }

    // ---- what waits counts as live (D340) ----

    fn photo(n: u8) -> cardinal_blob::BlobRef {
        cardinal_blob::BlobRef {
            id: [n; 32],
            key: [n; 32],
            size: 5,
            levels: 0,
        }
    }

    impl Person {
        /// Says something in `g` with a [`photo`] to it.
        fn shows(&mut self, g: &SpaceId, n: u8) -> (EntryId, Vec<u8>) {
            let c = relationship::conversation(self.space(g)).unwrap();
            let picture = relationship::Attachment {
                name: format!("{n}.jpg"),
                blob: photo(n).to_record(),
                media_type: "image/jpeg".into(),
            };
            let op = relationship::create_with(c, "look", None, &[picture]);
            self.core.write_entry(g, vec![op]).unwrap()
        }

        /// Which photos of `g` are live here, and which of those only
        /// because they wait, as everything that asks tells it: what is
        /// kept, what is freed, and what a host is to go on storing.
        fn photos(&self, g: &SpaceId) -> (Vec<u8>, Vec<u8>) {
            let sorted = |mut all: Vec<u8>| {
                all.sort();
                all.dedup();
                all
            };
            let of =
                |all: Vec<crate::fetch::Whose>| sorted(all.iter().map(|w| w.blob.id[0]).collect());
            let live = of(self.core.live_blobs(g));
            let kept = crate::keeping::current(&self.core).into_iter();
            let kept = kept.filter(|l| l.spaces.contains(g));
            assert_eq!(sorted(kept.map(|l| l.blob.id[0]).collect()), live);
            let not_freed = crate::cleanup::space_blobs(&self.core);
            let not_freed = not_freed.into_iter().find(|s| s.space == *g).unwrap();
            let not_freed = not_freed.live.iter().map(|b| b.id[0]).collect();
            assert_eq!(sorted(not_freed), live);
            (live, of(self.core.waiting_blobs(g)))
        }
    }

    /// D340: Ana's phone shows a photo and is lost. While that waits for
    /// her review it is as live as what is current, on her laptop and on
    /// Bo's device, and so is what Cy put beneath it. Her review ends that:
    /// what it keeps is current again, and what it leaves out goes as an
    /// old version does.
    #[test]
    fn what_waits_for_a_review_is_live_until_it_is_done() {
        for keeps in [true, false] {
            let ([mut phone, mut laptop, mut bo, mut cy, _], g) = a_group_only_the_phone_wrote_in();
            let key = phone.core.keys.key();
            let (first, shown) = phone.shows(&g, 7);
            for p in [&mut laptop, &mut bo, &mut cy] {
                p.takes(&g, std::slice::from_ref(&shown));
            }
            // Cy adds to it, which vouches for nothing of Ana's
            let field =
                Record::new().with(9, cardinal_encoding::Value::list([photo(9).to_record()]));
            let under = cardinal_space::entry::derived_id(&first, 0);
            let op = SpaceOp::create(NodeKind::Uint(77), under, "", field);
            let (_, added) = cy.core.write_entry(&g, vec![op]).unwrap();
            for p in [&mut laptop, &mut bo] {
                p.takes(&g, std::slice::from_ref(&added));
                assert_eq!(p.photos(&g), (vec![7, 9], vec![]));
            }
            loses(&mut laptop, &key);
            bo.hears(&laptop);
            // before anything is kept, when the group itself has fallen
            assert_eq!(bo.photos(&g), (vec![7, 9], vec![7, 9]));
            let kept = laptop.keeps_for_others(&g, &mut Gone::default());
            bo.takes(&g, &kept);
            for p in [&laptop, &bo] {
                assert!(crate::fetch::state_blobs(p.space(&g)).is_empty());
                assert_eq!(p.photos(&g), (vec![7, 9], vec![7, 9]));
            }
            // hers on her devices, with the copies she wants
            let copies = |p: &Person| {
                let all = crate::keeping::current(&p.core).into_iter();
                all.filter(|l| l.blob == photo(7)).find_map(|l| l.copies)
            };
            assert_eq!(copies(&laptop), Some(crate::keeping::COPIES));
            assert_eq!(copies(&bo), None);

            let keep: &[EntryId] = if keeps { &[] } else { &[first] };
            let (written, _) = laptop.core.review_keep(&g, keep).unwrap();
            for (space, bytes) in written {
                bo.takes(&space, &[bytes]);
            }
            for p in [&laptop, &bo] {
                let live = if keeps { vec![7, 9] } else { vec![] };
                assert_eq!(p.photos(&g), (live, vec![]));
                let known = crate::cleanup::history_blobs(p.space(&g));
                assert!(known.contains_key(&[7; 32]), "an old version, if not");
            }
        }
    }

    /// D347: what the lost phone wrote and a friend's device brings only
    /// after the review awaits another, on Ana's laptop and in Bo's window
    /// alike, where nobody says she did not write it. What she left out, and
    /// what comes later and builds on that, stays left out.
    #[test]
    fn what_arrives_after_the_review_is_asked_about_again() {
        let ([mut phone, mut laptop, mut bo, _, _], g) = a_group_only_the_phone_wrote_in();
        let key = phone.core.keys.key();
        let (first, one) = phone.shows(&g, 7);
        let (late, two) = phone.shows(&g, 8);
        let (after, three) = phone.shows(&g, 9);
        for p in [&mut laptop, &mut bo] {
            p.takes(&g, std::slice::from_ref(&one));
        }
        loses(&mut laptop, &key);
        bo.hears(&laptop);
        let kept = laptop.keeps_for_others(&g, &mut Gone::default());
        bo.takes(&g, &kept);
        let waiting = |p: &Person| {
            let mut all = p.core.to_review();
            all.retain(|(id, _)| *id == g);
            all
        };
        // each review, with what it leaves out, as Bo hears of it
        let review = |laptop: &mut Person, bo: &mut Person, not_me: &[EntryId]| {
            let (written, kept) = laptop.core.review_keep(&g, not_me).unwrap();
            for (space, bytes) in written {
                bo.takes(&space, &[bytes]);
            }
            assert!(waiting(laptop).is_empty());
            kept
        };
        assert!(review(&mut laptop, &mut bo, &[]) > 0);
        assert!(laptop.space(&g).validity().valid.contains(&first));

        // Cy's device was away, and brings the second only now
        for p in [&mut laptop, &mut bo] {
            p.takes(&g, std::slice::from_ref(&two));
            assert!(p.space(&g).left_out_by(&phone.id()).is_empty(), "not hers");
            assert_eq!(p.photos(&g).1, vec![8], "live while it waits (D340)");
        }
        assert_eq!(waiting(&laptop), [(g, vec![late])], "only the new");
        assert_eq!(review(&mut laptop, &mut bo, &[late]), 0);

        // and what builds on what she left out is left out unasked
        for p in [&mut laptop, &mut bo] {
            p.takes(&g, std::slice::from_ref(&three));
            let out = p.space(&g).left_out_by(&phone.id());
            assert!(out.contains(&late) && out.contains(&after) && !out.contains(&first));
            assert!(p.photos(&g).1.is_empty());
        }
        assert!(waiting(&laptop).is_empty());
    }

    /// D347: Ana's lost phone had taken Cy out, which waits. Not knowing,
    /// she takes him out again. "Keep all" then keeps what the phone said
    /// and leaves its change out, whichever of the two has the smaller id,
    /// so that nobody is moved back; and nobody is asked about it again.
    #[test]
    fn keep_all_leaves_out_a_change_where_the_group_has_moved_on() {
        let store = cardinal_blob::MemStore::new();
        let said = "from the phone";
        let (mut new, mut bo, cy, g, s, lost) =
            a_change_nothing_vouches_for_after(&store, Some(said), false);
        let fell = new.core.moves_awaiting(&g)[0].entry;
        let made = new.core.succeed(&store, &g, &[(bo.id(), WRITER)]);
        let again = made.unwrap().new;
        bo.syncs(&new, &g, &store);
        bo.syncs(&new, &again, &store);
        assert!(change_stands(&bo, &g, &again, &cy));
        assert!(new.core.moves_awaiting(&g).is_empty(), "not offered");
        assert!(crate::groups::changes_awaiting(&new.core, &g).is_empty());
        assert!(!new.core.awaits_review(&s, &s));
        // she is still asked about what the phone said there before it
        let listed: Vec<SpaceId> = new.core.to_review().iter().map(|(x, _)| *x).collect();
        assert!(listed.contains(&g) && !listed.contains(&s));
        let (written, kept) = new.core.review_keep(&g, &[]).unwrap();
        assert!(kept > 0 && written.iter().all(|(space, _)| *space == g));
        for (space, bytes) in written {
            bo.takes(&space, &[bytes]);
        }
        new.core.follow(&store);
        bo.core.follow(&store);
        for p in [&new, &bo] {
            // neither half of it counts, so that no smaller id of its can
            // move anyone back
            assert!(p.core.is_set_aside(&g, &fell));
            assert!(p.space(&g).left_out_by(&new.id()).contains(&fell));
            assert!(change_stands(p, &g, &again, &cy));
            assert_eq!(p.core.current(&g), again);
            assert!(p.said(&g).contains(&said.to_owned()), "kept");
        }
        let listed = new.core.to_review();
        assert!(listed.iter().all(|(x, _)| ![s, g].contains(x)));
        assert!(new.core.standing_changes_of(&lost).is_empty());
    }

    /// Takes `key`, one of `ana`'s devices, out of her log as lost, as
    /// `by` hears of it.
    fn loses(ana: &mut Person, key: &KeyId) {
        let root = ana.root.clone();
        let ident = ana.core.identity.as_mut().unwrap();
        let e = ident.log.remove_lost_key(&root, key).unwrap();
        ident.record_own(&e).unwrap();
        ana.core.identity_updated();
    }

    /// D334, the case it is for: Ana takes Cy out on her phone, her laptop
    /// follows, and the phone is lost. The group stands, with its members
    /// and what they wrote since. The change is listed to undo, and undo is
    /// the owner putting it right: the group moves on again with Cy as he
    /// was.
    #[test]
    fn a_change_another_device_followed_survives_the_phone_that_made_it() {
        let ([mut phone, mut bo, cy], g) = family();
        let store = cardinal_blob::MemStore::new();
        let mut laptop = phone.second_device();
        bo.core.ingest_other(phone.id(), &phone.log()).unwrap();
        laptop.takes(&g, &phone.all_of(&g));
        let s = phone
            .core
            .succeed(&store, &g, &[(bo.id(), WRITER)])
            .unwrap()
            .new;
        laptop.syncs(&phone, &g, &store);
        // the phone hears nothing back: it wrote the change itself, and
        // vouches for nothing
        assert!(phone.core.follow(&store).is_empty());
        bo.syncs(&laptop, &g, &store);
        bo.syncs(&laptop, &s, &store);
        bo.says(&s, "a year of messages");
        laptop.syncs(&bo, &s, &store);
        let key = phone.core.keys.key();
        assert!(laptop.core.standing_changes_of(&[]).is_empty());
        loses(&mut laptop, &key);
        laptop.core.follow(&store);
        bo.core.ingest_other(laptop.id(), &laptop.log()).unwrap();
        bo.core.follow(&store);
        for p in [&laptop, &bo] {
            assert!(change_stands(p, &g, &s, &cy.id()));
            assert!(p.said(&s).contains(&"a year of messages".to_owned()));
        }
        assert!(laptop.core.moves_awaiting(&g).is_empty());
        assert!(crate::groups::changes_not_counting(&laptop.core, &key).is_empty());
        assert_eq!(laptop.core.standing_changes_of(&[key]), [(g, s)]);
        let c = crate::groups::kept_change_json(&laptop.core, &g, &s, None).unwrap();
        assert_eq!(c["taken_out"], serde_json::json!(["Cy"]), "{c}");
        assert_eq!(c["can_undo"], true);
        assert_eq!(c["by"], "You");
        assert!(c["undo"].as_str().unwrap().contains("adds back Cy"), "{c}");
        // the undo: Cy back, as a writer, as before
        let undo = laptop.core.undo_of(&s).unwrap();
        assert_eq!(undo.out, vec![(cy.id(), WRITER)]);
        let named = undo_named(laptop.space(&s), &undo).unwrap();
        assert!(named.contains(&(cy.id(), WRITER)), "{named:?}");
        assert!(named.contains(&(bo.id(), WRITER)), "{named:?}");
        let again = laptop.core.succeed(&store, &s, &named).unwrap().new;
        assert_eq!(laptop.space(&again).role_of(&cy.id()), Some(WRITER));
        assert_eq!(laptop.space(&again).owner(), Some(laptop.id()));
        // once undone, there is nothing left to undo
        let err = undo_named(laptop.space(&again), &undo).unwrap_err();
        assert!(format!("{err}").contains("nothing of that change"), "{err}");
        // the change is still listed, until the person dismisses it
        assert_eq!(laptop.core.standing_changes_of(&[key]), [(g, s)]);
    }

    /// D334: a device vouches again where the one that had is lost first.
    /// Of three devices, the laptop vouched; it is removed as lost, and the
    /// tablet, which had nothing to add, vouches before the phone goes too.
    #[test]
    fn a_third_device_vouches_once_the_one_that_did_is_lost() {
        let ([mut phone, bo, cy], g) = family();
        let store = cardinal_blob::MemStore::new();
        let mut laptop = phone.second_device();
        let mut tablet = phone.second_device();
        laptop.core.ingest_identity(&phone.log(), None).unwrap();
        for p in [&mut laptop, &mut tablet] {
            p.takes(&g, &phone.all_of(&g));
        }
        let s = phone
            .core
            .succeed(&store, &g, &[(bo.id(), WRITER)])
            .unwrap()
            .new;
        laptop.syncs(&phone, &g, &store);
        // the tablet hears of both at once: witnessed already
        tablet.takes(&s, &laptop.set_of(&s));
        tablet.syncs(&laptop, &g, &store);
        tablet.syncs(&laptop, &s, &store);
        let succeed = tablet.core.own_ends(&g)[0].entry;
        assert!(!tablet.space(&g).not_yet_witnessed(&succeed));
        loses(&mut tablet, &laptop.core.keys.key());
        assert!(tablet.space(&g).not_yet_witnessed(&succeed));
        tablet.core.follow(&store);
        assert!(!tablet.space(&g).not_yet_witnessed(&succeed));
        assert!(!tablet.space(&s).not_yet_witnessed(&s));
        loses(&mut tablet, &phone.core.keys.key());
        tablet.core.follow(&store);
        assert!(change_stands(&tablet, &g, &s, &cy.id()));
    }

    /// Ana's phone hands her group on to Bo; her laptop has it. The people,
    /// the group, Bo's space, and Ana's second device.
    fn handed_on_by_a_phone(
        store: &cardinal_blob::MemStore,
    ) -> ([Person; 3], Person, SpaceId, SpaceId) {
        let ([mut ana, mut bo, cy], g) = family();
        let mut laptop = ana.second_device();
        bo.core.ingest_other(ana.id(), &ana.log()).unwrap();
        laptop.takes(&g, &ana.all_of(&g));
        let word = laptop.says(&g, "from the laptop");
        ana.takes(&g, &[word]);
        let named = [(ana.id(), ADMIN), (cy.id(), WRITER)];
        let (s, genesis) = bo.core.make_handed(store, &g, &named).unwrap();
        ana.takes(&g, &[genesis]);
        ana.core.hand_on(store, &g, &s).unwrap();
        laptop.syncs(&ana, &g, store);
        ([ana, bo, cy], laptop, g, s)
    }

    /// D334, "A hand-on is confirmed on purpose": the laptop vouches for
    /// nothing, and asks. Unconfirmed, it falls when the phone is lost, and
    /// is no part of the review; the person is told, and a yes given then
    /// brings it back. Confirmed before, it stands through the loss.
    #[test]
    fn a_hand_on_falls_unless_confirmed_and_is_confirmed_after_the_loss_too() {
        for confirmed in [false, true] {
            let store = cardinal_blob::MemStore::new();
            let ([ana, mut bo, _cy], mut laptop, g, s) = handed_on_by_a_phone(&store);
            assert_eq!(laptop.core.moves_to_confirm(&g), [(g, s)]);
            assert!(ana.core.moves_to_confirm(&g).is_empty(), "its own");
            let end = laptop.core.own_ends(&g)[0].clone();
            assert_eq!(end.new_owner, Some(Some(bo.id())));
            assert!(laptop.space(&g).not_yet_witnessed(&end.entry));
            // the group it was handed on as is an offer until it is taken
            // up, and asks from then on
            laptop.lists(&s);
            let listed = crate::groups::list_of(&laptop.core).groups;
            let listed = listed.iter().find(|x| x.group == s).expect("listed");
            let shown = &listed.to_confirm.as_ref().unwrap()[0];
            assert_eq!(shown.handed_to.as_deref(), Some("Bo"));
            assert_eq!((shown.group, shown.to), (Some(g), Some(s)));
            assert_eq!(shown.by.as_deref(), Some("You"));
            let key = ana.core.keys.key();
            let gone = crate::groups::changes_not_counting(&laptop.core, &key);
            assert_eq!(gone.len(), 1);
            assert_eq!((gone[0].lost, gone[0].waits), (Some(true), Some(false)));
            if confirmed {
                // one the person was not shown is not kept
                let other = laptop.core.confirm_moves_to(&g, &[(g, [9; 32])]);
                assert!(other.unwrap().is_empty());
                let kept = laptop.core.confirm_moves(&g, &[g]).unwrap();
                assert_eq!(kept.len(), 1, "the succeed alone");
                assert!(laptop.core.confirm_moves(&g, &[g]).unwrap().is_empty());
                assert!(laptop.core.moves_to_confirm(&g).is_empty());
            }
            loses(&mut laptop, &key);
            laptop.core.follow(&store);
            assert_eq!(laptop.space(&g).ended(), confirmed);
            bo.core.ingest_other(laptop.id(), &laptop.log()).unwrap();
            bo.syncs(&laptop, &g, &store);
            assert_eq!(bo.space(&g).ended(), confirmed);
            if confirmed {
                // listed, and only Bo can hand it back
                assert_eq!(laptop.core.standing_changes_of(&[key]), [(g, s)]);
                let c = crate::groups::kept_change_of(&laptop.core, &g, &s, None).unwrap();
                assert!(!c.can_undo && c.handed_to.as_deref() == Some("Bo"));
                assert!(laptop.core.undo_of(&s).is_err());
                continue;
            }
            assert!(laptop.core.standing_changes_of(&[key]).is_empty());
            // no part of the review, whatever else is
            assert!(!laptop.core.awaits_review(&g, &end.entry));
            assert!(laptop.core.moves_awaiting(&g).is_empty());
            let fell = fell_in(&laptop, &g);
            assert_eq!((fell.lost, fell.waits), (Some(true), Some(false)));
            assert_eq!(fell.handed_to.as_deref(), Some("Bo"));
            assert_eq!((fell.to, fell.id), (Some(s), Some(end.entry)));
            // it was them
            let kept = laptop.core.confirm_moves_to(&g, &[(g, s)]).unwrap();
            assert_eq!(kept.len(), 1);
            laptop.core.follow(&store);
            assert!(laptop.space(&g).ended());
            assert!(laptop.core.succession_news(&g).1.is_empty());
            bo.syncs(&laptop, &g, &store);
            assert!(bo.space(&g).ended());
            assert_eq!(bo.core.current(&g), s);
        }
    }

    /// D334: "Keep all" keeps what the lost phone wrote before a hand-on,
    /// and never the hand-on.
    #[test]
    fn keep_all_never_keeps_a_hand_on() {
        let store = cardinal_blob::MemStore::new();
        let ([mut ana, mut bo, cy], g) = family();
        let mut laptop = ana.second_device();
        laptop.takes(&g, &ana.all_of(&g));
        let word = ana.says(&g, "from the phone");
        let named = [(ana.id(), ADMIN), (cy.id(), WRITER)];
        bo.core.ingest_other(ana.id(), &ana.log()).unwrap();
        bo.takes(&g, &[word]);
        let (s, genesis) = bo.core.make_handed(&store, &g, &named).unwrap();
        ana.takes(&g, &[genesis]);
        ana.core.hand_on(&store, &g, &s).unwrap();
        laptop.syncs(&ana, &g, &store);
        loses(&mut laptop, &ana.core.keys.key());
        laptop.core.follow(&store);
        assert!(!laptop.said(&g).contains(&"from the phone".to_owned()));
        laptop.core.review_keep(&g, &[]).unwrap();
        laptop.core.follow(&store);
        assert!(laptop.said(&g).contains(&"from the phone".to_owned()));
        assert!(!laptop.space(&g).ended(), "the hand-on is not kept with it");
        assert_eq!(laptop.space(&g).owner(), Some(laptop.id()));
    }

    /// After a recovery by guardians, a hand-on another of the person's old
    /// devices confirmed before the loss stands, the new device writing the
    /// same `keep` again; one nothing kept fell, and a phone's `keep` of its
    /// own hand-on keeps nothing.
    #[test]
    fn a_hand_on_kept_before_the_loss_stands_after_a_recovery() {
        for (confirmed, thief) in [(true, false), (false, false), (false, true), (true, true)] {
            let store = cardinal_blob::MemStore::new();
            let ([mut ana, mut bo, _cy], mut laptop, g, s) = handed_on_by_a_phone(&store);
            let end = laptop.core.own_ends(&g)[0].clone();
            if thief {
                let ident = ana.core.identity.as_ref().unwrap();
                let h = ana.core.spaces.get_mut(&g).unwrap();
                let own = vec![SpaceOp::keep(end.signer, &[end.entry])];
                h.write_keeps(ident, &ana.core.keys, own).unwrap();
                bo.syncs(&ana, &g, &store);
            }
            if confirmed {
                assert_eq!(laptop.core.confirm_moves(&g, &[g]).unwrap().len(), 1);
            }
            bo.syncs(&laptop, &g, &store);
            let lost = [ana.core.keys.key(), laptop.core.keys.key()];
            let (g1, g2) = (Person::new(), Person::new());
            let (mut new, log) = recovered_device(&ana, [&g1, &g2]);
            bo.core.ingest_other(ana.id(), &log).unwrap();
            new.takes(&g, &bo.set_of(&g));
            assert!(!new.space(&g).ended(), "nothing kept yet");
            let written = new.core.keep_earlier_keeps(&lost).unwrap();
            assert_eq!(written.len(), usize::from(confirmed));
            assert_eq!(new.space(&g).ended(), confirmed);
            for (space, bytes) in written {
                bo.takes(&space, &[bytes]);
            }
            bo.core.follow(&store);
            assert_eq!(bo.space(&g).ended(), confirmed);
            let _ = s;
        }
    }

    /// D258 (`profiles.md#journal`): after a recovery by guardians the old
    /// journal comes back from a host. Its people seen are used at once,
    /// each marked as noted by the person's old devices where the journal
    /// read lacks it; its read positions count for nothing; it is one line
    /// in the review. Once reviewed, what was kept is copied in, the marks
    /// go, and it is dropped.
    #[test]
    fn the_old_journals_people_seen_are_used_at_once_and_marked() {
        use cardinal_space::journal;
        let mut ana = Person::new();
        let (g1, g2) = (Person::new(), Person::new());
        let (dee, eve, group) = ([0xdd; 32], [0xee; 32], [0x6a; 32]);
        ana.core.saw_self_name(&dee, "Dee", Heard::Hello);
        ana.core.saw_self_name(&eve, "Eve", Heard::Hello);
        ana.core
            .write_journal(|st| journal::position_ops(st, &group, Some([7; 16])))
            .unwrap();
        let acc = ana.core.account_id().unwrap();
        let old = ana.core.journal_id().unwrap();
        let (mut new, _) = recovered_device(&ana, [&g1, &g2]);
        new.takes(&acc, &ana.all_of(&acc));
        new.core.keep_account_back().unwrap();
        let (named, _) = new.core.journal_after_recovery().unwrap();
        assert_eq!(named, [old]);
        // the new device sees Eve itself, by another name too
        new.core.saw_self_name(&eve, "Eve", Heard::Hello);
        new.core.saw_self_name(&eve, "Evie", Heard::Hello);
        assert!(new.core.past_names(&dee).is_empty(), "not here yet");
        // a host gives the old one back; its genesis is kept at once
        new.takes(&old, &ana.all_of(&old));
        let listed = new.core.listed_in_account();
        new.core.keep_geneses(&listed);
        // used at once, and marked where the journal read lacks it
        let n = new.core.names_of(&dee);
        assert!(n.old_devices, "Dee only from the old devices");
        assert_eq!(n.past_self_given.len(), 1);
        assert!(n.past_self_given[0].old_devices);
        assert!(new.core.people_seen().contains(&dee));
        let n = new.core.names_of(&eve);
        assert!(!n.old_devices, "Eve seen here too");
        assert!(n.past_self_given.iter().all(|s| !s.old_devices));
        // its read positions count for nothing until kept
        assert!(new.core.read_positions(&group).is_empty());
        assert!(new.core.absorb_old_journal(&old).unwrap().is_none());
        // one line in the review
        let review: Vec<SpaceId> = new.core.to_review().into_iter().map(|(s, _)| s).collect();
        assert!(review.contains(&old), "{review:?}");
        new.core.review_keep(&old, &[]).unwrap();
        // then copied in, and dropped
        assert!(new.core.absorb_old_journal(&old).unwrap().is_some());
        assert!(!new.holds(&old), "dropped");
        assert!(new.core.old_seen().is_none());
        let n = new.core.names_of(&dee);
        assert!(!n.old_devices);
        assert_eq!(n.past_self_given.len(), 1, "copied in");
        assert!(!n.past_self_given[0].old_devices);
        assert_eq!(new.core.read_positions(&group), [Some([7; 16])]);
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

    /// The review of 2026-11-23: a move is the group it left and the one
    /// it went to. Ana's phone hands her group on to Bo and her tablet to
    /// Cy, before either hears of the other. The laptop is shown the first,
    /// and the tablet's arrives before the person says OK: named by both
    /// ends, the one shown is kept, and not the other; named by the group it
    /// left alone, which is now either, it is refused.
    #[test]
    fn a_move_is_named_by_where_it_went_too() {
        let ([mut phone, mut bo, mut cy], g) = family();
        let store = cardinal_blob::MemStore::new();
        let mut tablet = phone.second_device();
        let mut laptop = phone.second_device();
        for p in [&mut tablet, &mut laptop] {
            p.core.ingest_identity(&phone.log(), None).unwrap();
            p.takes(&g, &phone.all_of(&g));
        }
        let me = phone.id();
        for p in [&mut bo, &mut cy] {
            p.core.ingest_other(me, &phone.log()).unwrap();
        }
        let named = [(me, ADMIN), (cy.id(), WRITER)];
        let (s1, one) = bo.core.make_handed(&store, &g, &named).unwrap();
        let named = [(me, ADMIN), (bo.id(), WRITER)];
        let (s2, two) = cy.core.make_handed(&store, &g, &named).unwrap();
        phone.takes(&g, &[one]);
        phone.core.hand_on(&store, &g, &s1).unwrap();
        tablet.takes(&g, &[two]);
        tablet.core.hand_on(&store, &g, &s2).unwrap();
        laptop.syncs(&phone, &g, &store);
        assert_eq!(laptop.core.moves_to_confirm(&g), [(g, s1)]);
        // before the person answers, the tablet's arrives
        laptop.syncs(&tablet, &g, &store);
        // by the group it left alone: either, so neither
        let e = laptop.core.confirm_moves(&g, &[g]).unwrap_err();
        assert!(e.to_string().contains("more than one place"), "{e}");
        let stands = laptop.space(&g).successor().unwrap();
        let other = if stands == s1 { s2 } else { s1 };
        // the one that does not stand is not taken back by a yes to it
        assert!(laptop.core.confirm_moves_to(&g, &[(g, other)]).is_err());
        let kept = laptop.core.confirm_moves_to(&g, &[(g, stands)]).unwrap();
        assert_eq!(kept.len(), 1);
        let unkept: Vec<SpaceId> = laptop
            .core
            .hand_ons_unkept(&g)
            .iter()
            .map(|e| e.to)
            .collect();
        assert_eq!(unkept, [other]);
    }

    /// The narrow path after a recovery by guardians (`hosts.md#restore`,
    /// D80, D81): a device the new root added may sync, beside its
    /// relationship with this person, a space its person started before
    /// it with a key it removed, set aside, so that a keep of theirs can
    /// reach it. Not a space someone else started, nor a successor whose
    /// succession is not kept yet, nor a genesis already witnessed; and no other device of theirs.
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
        let device_space = dee.core.keys.space_key();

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
        // a successor, before the succession is kept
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
        sp.write_keeps(
            &log,
            &new.space,
            vec![SpaceOp::keep(device_space, &[kept])],
            None,
        )
        .unwrap();
        assert!(!unwitnessed(&ana, &kept));
        assert!(!ana.core.recovered_owns(&dee.id(), &new.key(), &kept));
        // and a successor once the review kept the `succeed` that names it:
        // the keep of its genesis can then reach it (D334)
        let sp = ana
            .core
            .spaces
            .get_mut(&old)
            .unwrap()
            .space
            .as_mut()
            .unwrap();
        let end = sp.ends()[0];
        let keep = |xs: &[EntryId]| vec![SpaceOp::keep(device_space, xs)];
        sp.write_keeps(&log, &new.space, keep(&[end]), Some(&end))
            .unwrap();
        assert!(unwitnessed(&ana, &successor));
        assert!(ana.core.recovered_owns(&dee.id(), &new.key(), &successor));
    }

    /// Nor is a device the narrow path's where no recovery took place, as
    /// one the person added with their words, after removing the device that
    /// started a space: those who were in the space wait for its `keep`
    /// together (D338), and it is one of them.
    #[test]
    fn a_device_no_recovery_added_takes_nothing_by_the_narrow_path() {
        use cardinal_identity::{DeviceKeys, IdentityOp, Power};
        let [mut ana, mut dee, _, _] = four();
        let to_ana = [(ana.id(), "Ana".to_owned())];
        let started = dee.core.create_group("Dee's", "Dee", &to_ana).unwrap();
        ana.takes(&started, &dee.all_of(&started));
        let mut log = standalone(&dee.log());
        let new = DeviceKeys::generate();
        log.add_key(
            &dee.root,
            &new.request(&dee.id(), Power::Admin).unwrap(),
            None,
        )
        .unwrap();
        log.append(&dee.root, vec![IdentityOp::remove_key(dee.core.keys.key())])
            .unwrap();
        let entries: Vec<Vec<u8>> = log.entries().map(IdentityEntry::encode).collect();
        ana.core.ingest_other(dee.id(), &entries).unwrap();
        let sp = ana.space(&started);
        assert!(sp.validity().unwitnessed.contains(&started));
        assert!(!ana.core.recovered_owns(&dee.id(), &new.key(), &started));
        assert!(ana.core.shares(&dee.id(), &started));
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
        // an application's space is left as a group is
        let app = daniel.core.create_app_space([5; 32], vec![]).unwrap();
        for who in [kids.id(), claude.id()] {
            let add = SpaceOp::add_member(who, cardinal_space::group::WRITER);
            daniel.core.write(&app, vec![add]).unwrap();
        }
        daniel.core.note_relayed(&app, &kids.id(), &claude.id());
        assert_eq!(daniel.core.relayed_for(&app).len(), 1);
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
        let written = ana
            .core
            .go_light(&cardinal_blob::MemStore::new(), &id)
            .unwrap();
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
        ana.core
            .go_light(&cardinal_blob::MemStore::new(), &id)
            .unwrap();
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
        ana.core
            .go_light(&cardinal_blob::MemStore::new(), &id)
            .unwrap();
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
        ana.core
            .go_light(&cardinal_blob::MemStore::new(), &id)
            .unwrap();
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
        // each device shows the two written at the same moment as they
        // became valid on it, its own first (D53)
        let (a, b) = (ana.said(&id), bo.said(&id));
        assert_eq!(a[..40], b[..40]);
        assert_eq!(a[40..], ["and meanwhile", "written while away"]);
        assert_eq!(b[40..], ["written while away", "and meanwhile"]);
    }

    /// `state.md#checkpoints`, field 3, and `state.md#light-holders`: a
    /// checkpoint gives its state blob, sealed under the checkpoint entry's
    /// own epoch, and another device of the person's starts from it as a
    /// light holder, checked against the state root, without working the
    /// state out. A blob that is not the root's, and a checkpoint of
    /// someone else's, are refused; and an entry that does not descend from
    /// the frontier still makes it fetch the whole history.
    #[test]
    fn another_device_starts_light_from_a_checkpoint_it_received() {
        let (mut ana, mut bo, id) = talked(60);
        let mut ana2 = ana.second_device();
        ana2.takes(&id, &ana.all_of(&id));
        // Bo writes while away; Ana says something, and her first device
        // goes light
        let late = bo.says(&id, "written while away");
        let hers = ana.says(&id, "and meanwhile");
        let store = cardinal_blob::MemStore::new();
        let written = ana.core.go_light(&store, &id).unwrap();
        let cp = ana.core.spaces[&id].light().unwrap().checkpoint.unwrap();
        // field 3: one blob of the canonical state, sealed with the
        // convergence secret of the checkpoint entry's own epoch
        let sp = ana.space(&id);
        let blob = sp.checkpoint_blob(&cp).expect("the state blob is given");
        let (_, root) = sp.checkpoint_in(&cp).unwrap();
        let epoch = sp.entry(&cp).unwrap().epoch();
        let key = sp.keyring().get(&epoch).unwrap().clone();
        let reference = cardinal_blob::BlobRef::from_record(&blob).unwrap();
        let fetch = cardinal_blob::NoFetch;
        let mut reader = cardinal_blob::BlobReader::new(&store, &fetch, reference);
        let mut canonical = Vec::new();
        std::io::Read::read_to_end(&mut reader, &mut canonical).unwrap();
        assert_eq!(Some(*blake3::hash(&canonical).as_bytes()), root);
        let again =
            super::succession::state_blob(&cardinal_blob::MemStore::new(), &key, &canonical);
        assert_eq!(again.unwrap().encode(), blob.encode());

        // Bo is not Ana: he starts from no checkpoint of hers
        bo.takes(&id, std::slice::from_ref(&hers));
        bo.takes(&id, &written);
        assert!(bo.core.received_checkpoint(&id, 1024).is_none());
        assert!(bo.core.go_light_from(&id, &cp, &canonical).is_err());
        assert!(bo.core.spaces[&id].light().is_none());

        // Ana's other device finds it, refuses a state that is not the
        // root's, and starts from the one that is
        ana2.takes(&id, &[hers]);
        ana2.takes(&id, &written);
        let (found, b) = ana2.core.received_checkpoint(&id, 1024).unwrap();
        assert_eq!((found, b.encode()), (cp, blob.encode()));
        let other = cardinal_space::State::new(Profile::RELATIONSHIP);
        let other = other.canonical().encode();
        assert!(ana2.core.go_light_from(&id, &cp, &other).is_err());
        assert!(ana2.core.spaces[&id].light().is_none());
        let mut flipped = canonical.clone();
        *flipped.last_mut().unwrap() ^= 1;
        assert!(ana2.core.go_light_from(&id, &cp, &flipped).is_err());
        ana2.core.go_light_from(&id, &cp, &canonical).unwrap();
        let l = ana2.core.spaces[&id].light().unwrap();
        assert_eq!((l.checkpoint, l.stale), (Some(cp), None));
        assert!(l.skeletons > 40, "{l:?}");
        assert_eq!(ana2.said(&id), ana.said(&id));
        assert_eq!(
            ana2.space(&id).state().canonical(),
            ana.space(&id).state().canonical()
        );
        // the one it is light from is not offered again
        assert!(ana2.core.received_checkpoint(&id, 1024).is_none());
        // a restart reads it back as it was
        let paths = Paths::at(ana2._dir.path());
        let back = Core::load(&paths, ana2.core.keys.clone()).unwrap();
        assert_eq!(back.spaces[&id].light(), ana2.core.spaces[&id].light());
        // and what does not descend from the frontier makes it fetch
        ana2.core.ingest_space(id, &[late]).unwrap();
        let h = &ana2.core.spaces[&id];
        assert!(matches!(
            h.light().unwrap().stale,
            Some(cardinal_space::Stale::NotAfter(_))
        ));
        assert!(h.fetching);
    }

    // ---- A member who cannot open an epoch (D144) ----

    /// Ana owns a group; Bo and Cy write in it, Dee only reads. Each has
    /// the others' logs, and Bo and Cy have said hello.
    fn a_group_of_four() -> ([Person; 4], SpaceId) {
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
        let roles = [
            (bo.id(), WRITER, "Bo"),
            (cy.id(), WRITER, "Cy"),
            (dee.id(), READER, "Dee"),
        ];
        let mut ops = group::genesis_ops_for(ana.id(), "Garden club", false);
        ops.extend(roles.iter().map(|(w, r, _)| SpaceOp::add_member(*w, *r)));
        ops.push(group::create_member(&ana.id(), "Ana", true));
        ops.extend(
            roles
                .iter()
                .map(|(w, _, n)| group::create_member(w, n, true)),
        );
        let to = [ana.enc(), bo.enc(), cy.enc(), dee.enc()];
        let to: Vec<&HybridPublicKey> = to.iter().collect();
        let ident = ana.core.identity.as_ref().unwrap();
        let signing = &ana.core.keys.device.space;
        let (sp, sealed) =
            Space::create_with(group::GROUP, &ident.log, signing, &to, ops, Some(now_ms()))
                .unwrap();
        let g = sp.id();
        ana.takes(&g, &[sealed.encode()]);
        for who in [&mut bo, &mut cy] {
            who.takes(&g, &ana.all_of(&g));
            let hi = who.says(&g, "hi");
            ana.takes(&g, &[hi]);
        }
        for who in [&mut bo, &mut cy, &mut dee] {
            who.takes(&g, &ana.all_of(&g));
        }
        assert_eq!(dee.role(&g, &dee), Some(READER));
        ([ana, bo, cy, dee], g)
    }

    impl Person {
        /// A writer's mistake, as a test hook: starts a new epoch whose
        /// wraps are those of `everyone`, and for `junk_for` one that
        /// opens to a key that is not the epoch's. It carries the current
        /// key, as a rotate must.
        fn rotates_with_a_junk_wrap(
            &mut self,
            space: &SpaceId,
            everyone: &[HybridPublicKey],
            junk_for: &HybridPublicKey,
        ) -> Vec<u8> {
            let ident = self.core.identity.as_ref().unwrap();
            let signing = &self.core.keys.device.space;
            let sp = self.space(space);
            let new = cardinal_space::EpochKey::generate();
            let current = sp.keyring().get(&sp.current_epoch().unwrap()).unwrap();
            let mut wraps = new.wrap_all(everyone.iter());
            let junk = cardinal_crypto::random_bytes::<32>();
            let ctx = cardinal_space::EpochKey::wrap_context(&new.id());
            wraps.push(cardinal_crypto::seal(junk_for, &junk, &ctx));
            let head = cardinal_space::space::author_head(&ident.log, &signing.public_key());
            let e = cardinal_space::SpaceEntryBuilder::new(
                sp.id(),
                &sp.heads(),
                ident.id(),
                head,
                new.id(),
            )
            .op(SpaceOp::rotate(&[current]))
            .wraps(&wraps)
            .time(now_ms())
            .sign(signing)
            .unwrap();
            let sealed = SealedEntry::seal(&e, &new, Some(wraps)).unwrap().encode();
            self.takes(space, std::slice::from_ref(&sealed));
            assert_eq!(self.space(space).current_epoch(), Some(new.id()));
            sealed
        }

        /// The epoch the reach node of `who` says here they are locked
        /// out of.
        fn says_locked_out(&self, space: &SpaceId, who: &Person) -> Vec<cardinal_space::EpochId> {
            let named = relationship::locked_out_of(self.space(space).state(), &who.id());
            named.into_iter().map(|(e, _)| e).collect()
        }
    }

    /// `spaces.md#a-member-who-cannot-open-an-epoch` (D144): a writer
    /// starts an epoch and leaves Cy's wrap out. Cy's device finds itself
    /// locked out only once it holds what a peer holds, tells its person,
    /// and says so in Cy's reach node under the epoch it holds, on the
    /// entries it can open; the others take that as valid. They see the
    /// notice with who started the epoch and when, Ana as the owner first;
    /// nothing rotates by itself, a reader cannot answer it, and Bo's yes
    /// lets Cy read again, after which Cy's device clears the field.
    #[test]
    fn a_member_left_out_of_an_epoch_says_so_and_a_writer_answers() {
        let ([mut ana, mut bo, mut cy, mut dee], g) = a_group_of_four();
        let everyone_but_cy = [ana.enc(), bo.enc(), dee.enc()];
        ana.begins_an_epoch(&g, &everyone_but_cy);
        let e = ana.space(&g).current_epoch().unwrap();
        let started = ana.last_entry(&g);
        let started_at = ana.space(&g).entry(&started).and_then(|x| x.time());
        assert!(started_at.is_some());
        ana.says(&g, "only some of us");

        // In the middle of a sync nothing is concluded.
        cy.takes(&g, &ana.all_of(&g));
        assert!(!cy.said(&g).contains(&"only some of us".to_owned()));
        let j = cy.core.judge_locked_out(&g, false).unwrap();
        assert!(j.newly.is_none() && j.wrote.is_none());
        assert!(cy.core.locked_out_here().is_empty());

        // Synced: locked out, told, and said in the space.
        let j = cy.core.judge_locked_out(&g, true).unwrap();
        let told = j.newly.expect("told");
        assert_eq!(told.epoch_id(), Some(e));
        let here = cy.core.locked_out_here();
        assert_eq!(here.len(), 1);
        assert_eq!((here[0].0, here[0].1.epoch_id()), (g, Some(e)));
        let said = j.wrote.expect("written");
        let id = cy.last_entry(&g);
        let sp = cy.space(&g);
        assert!(sp.validity().is_valid(&id));
        // under the newest epoch it holds, which is not the one it lacks
        let written = sp.entry(&id).unwrap();
        assert_eq!(Some(written.epoch()), sp.current_epoch());
        assert_ne!(written.epoch(), e);
        assert!(!written.starts_epoch());
        assert_eq!(cy.says_locked_out(&g, &cy), [e]);
        // said once
        let again = cy.core.judge_locked_out(&g, true).unwrap();
        assert!(again.wrote.is_none() && again.newly.is_none());
        // and it stands across a restart
        cy.restarts();
        assert_eq!(cy.core.locked_out_here(), here);

        // The others take it, written on older parents, as valid.
        let all = ana.all_of(&g);
        for who in [&mut ana, &mut bo, &mut dee] {
            who.takes(&g, &all);
            who.takes(&g, std::slice::from_ref(&said));
            assert!(who.space(&g).validity().is_valid(&id));
            assert_eq!(who.says_locked_out(&g, &cy), [e]);
        }
        // its parents are older than the epoch it names
        assert!(!ana.space(&g).dag().is_ancestor(&started, &id));
        let notices = bo.core.locked_out_notices(None);
        assert_eq!(notices.len(), 1);
        let n = &notices[0];
        assert_eq!((n.space, n.who, n.epoch), (g, cy.id(), e));
        assert_eq!(n.started_by, Some((ana.id(), started_at)));
        assert!(n.current && n.may_rotate && !n.owner && n.untrusted.is_none());
        let mine = ana.core.locked_out_notices(Some(&g));
        assert!(mine[0].owner && mine[0].may_rotate);
        // Dee, a reader, sees it too (D144), and is told who can answer it.
        let theirs = dee.core.locked_out_notices(Some(&g));
        assert_eq!(
            (theirs.len(), theirs[0].who, theirs[0].epoch),
            (1, cy.id(), e)
        );
        assert!(!theirs[0].may_rotate);
        let why = theirs[0].why_not.clone().unwrap_or_default();
        assert!(why.contains("Only a writer"), "{why}");

        // Nothing rotates for it by itself.
        for who in [&mut ana, &mut bo] {
            assert!(who.core.rotate_if_due(&g).unwrap().is_none());
            assert!(who.core.contests().is_empty());
            who.says(&g, "still here");
            assert!(!who.began_an_epoch(&g));
        }

        // A reader cannot answer it; a writer's yes is a rotate.
        let refused = dee.core.refresh(&g).unwrap_err().to_string();
        assert!(refused.contains("Only a writer"), "{refused}");
        bo.takes(&g, &ana.all_of(&g));
        let (fresh, entry, left_out) = bo.core.refresh(&g).unwrap();
        assert_ne!(fresh, e);
        assert!(left_out.is_empty());
        assert!(bo.began_an_epoch(&g));

        // Cy reads again, what was kept from it included, and clears the field.
        cy.takes(&g, &bo.all_of(&g));
        assert!(cy.said(&g).contains(&"only some of us".to_owned()));
        let j = cy.core.judge_locked_out(&g, false).unwrap();
        assert!(j.ended);
        assert!(cy.core.locked_out_here().is_empty());
        let cleared = j.wrote.expect("cleared");
        assert!(cy.says_locked_out(&g, &cy).is_empty());
        assert!(!relationship::says_locked_out(
            cy.space(&g).state(),
            &cy.id()
        ));
        bo.takes(&g, &[entry, cleared]);
        assert!(bo.core.locked_out_notices(None).is_empty());
    }

    /// D145 (`spaces.md#a-member-who-cannot-open-an-epoch`): Cy, a writer
    /// cut out of Ana's epoch, starts one himself by his person's choice
    /// (`refresh`), on the entries he can open, wrapped for every member,
    /// himself included, carrying the key of the epoch current in its
    /// past. Ana then holds two concurrent epochs; her next write
    /// descends from both and is under the later in log order
    /// (`#concurrent-epochs`), which Cy reads exactly when it is his.
    #[test]
    fn a_writer_locked_out_may_start_an_epoch_of_their_own() {
        let ([mut ana, bo, mut cy, mut dee], g) = a_group_of_four();
        let first = ana.space(&g).current_epoch().unwrap();
        let everyone_but_cy = [ana.enc(), bo.enc(), dee.enc()];
        ana.begins_an_epoch(&g, &everyone_but_cy);
        let hers = ana.space(&g).current_epoch().unwrap();
        let her_start = ana.last_entry(&g);
        ana.says(&g, "only some of us");
        cy.takes(&g, &ana.all_of(&g));
        let said = cy.core.judge_locked_out(&g, true).unwrap().wrote.unwrap();
        assert_eq!(cy.core.locked_out_notices(Some(&g)).len(), 0);

        // his own yes: no notice of anyone else's is needed
        let (his, entry, left_out) = cy.core.refresh(&g).unwrap();
        assert_ne!(his, hers);
        assert!(left_out.is_empty());
        assert!(cy.began_an_epoch(&g));
        let his_start = cy.last_entry(&g);
        // carrying the key current in its past: the genesis epoch's
        let started = cy.space(&g).entry(&his_start).unwrap();
        let carried: Vec<cardinal_space::EpochId> = started
            .ops()
            .iter()
            .filter_map(|o| match o.body() {
                SpaceOpBody::Rotate { previous } => Some(previous.clone()),
                _ => None,
            })
            .flatten()
            .map(|(e, _)| e)
            .collect();
        assert_eq!(carried, [first]);
        assert!(
            !cy.space(&g).dag().contains(&her_start),
            "built on what he opens"
        );

        // Every member opens it; Dee, a reader, too.
        ana.takes(&g, &[said, entry]);
        assert!(ana.space(&g).dag().contains(&his_start));
        dee.takes(&g, &ana.all_of(&g));
        assert!(dee.space(&g).dag().contains(&his_start));

        // Ana's next write descends from both epochs, starts none, and is
        // under the later of the two in log order.
        ana.says(&g, "both of us");
        let id = ana.last_entry(&g);
        let sp = ana.space(&g);
        assert!(sp.dag().is_ancestor(&her_start, &id));
        assert!(sp.dag().is_ancestor(&his_start, &id));
        let written = sp.entry(&id).unwrap();
        assert!(!written.starts_epoch());
        let order = sp.dag().log_order();
        let at = |x: &EntryId| order.iter().position(|y| y == x).unwrap();
        let later = if at(&her_start) > at(&his_start) {
            hers
        } else {
            his
        };
        assert_eq!(sp.current_epoch(), Some(later));
        assert_eq!(written.epoch(), later);
        let sealed_id = sp
            .sealed_entries()
            .find(|(x, _)| **x == id)
            .map(|(_, s)| s.sealed_id())
            .unwrap();
        // Cy opens it exactly when that epoch is his. Its other parents
        // are under Ana's epoch, which he still lacks.
        cy.takes(&g, &ana.all_of(&g));
        let opens = cy.space(&g).keyring().get(&later).is_some();
        assert_eq!(opens, later == his);
        let waits = cy.core.spaces[&g]
            .pending()
            .iter()
            .any(|p| p.sealed_id() == sealed_id);
        assert_eq!(waits, later != his);
        assert!(!cy.said(&g).contains(&"only some of us".to_owned()));

        // A rotate that descends from both carries both keys: Ana's yes
        // to his notice lets him read everything.
        let (_, entry, _) = ana.core.refresh(&g).unwrap();
        cy.takes(&g, std::slice::from_ref(&entry));
        let said = cy.said(&g);
        assert!(said.contains(&"only some of us".to_owned()), "{said:?}");
        assert!(said.contains(&"both of us".to_owned()), "{said:?}");
    }

    /// D144: a wrap that opens to a key that is not the epoch's leaves its
    /// member out as surely as no wrap, and their device says so the same
    /// way; one wrapped as it should be is not locked out.
    #[test]
    fn a_wrap_with_a_junk_key_locks_its_member_out() {
        let ([mut ana, mut bo, mut cy, mut dee], g) = a_group_of_four();
        let others = [ana.enc(), bo.enc(), dee.enc()];
        let cy_key = cy.enc();
        ana.rotates_with_a_junk_wrap(&g, &others, &cy_key);
        let e = ana.space(&g).current_epoch().unwrap();
        ana.says(&g, "behind a junk key");
        for who in [&mut bo, &mut cy, &mut dee] {
            who.takes(&g, &ana.all_of(&g));
        }
        assert!(bo.said(&g).contains(&"behind a junk key".to_owned()));
        assert!(!cy.said(&g).contains(&"behind a junk key".to_owned()));
        for who in [&mut bo, &mut dee] {
            let j = who.core.judge_locked_out(&g, true).unwrap();
            assert!(j.newly.is_none() && j.wrote.is_none());
        }
        let j = cy.core.judge_locked_out(&g, true).unwrap();
        assert_eq!(j.newly.and_then(|l| l.epoch_id()), Some(e));
        bo.takes(&g, &[j.wrote.unwrap()]);
        let n = bo.core.locked_out_notices(Some(&g));
        assert_eq!((n.len(), n[0].who, n[0].epoch), (1, cy.id(), e));
        assert!(n[0].started_by.is_some_and(|(w, _)| w == ana.id()));
    }

    /// D144: for a member this device knows to be contested, the notice
    /// says so and no rotation is offered: a new epoch would leave them
    /// out as well.
    #[test]
    fn a_notice_of_a_contested_member_offers_no_rotation() {
        let (mut ana, mut bo, mut cy, g) = a_group_with_a_guarded_member();
        let everyone_but_cy = [ana.enc(), bo.enc()];
        ana.begins_an_epoch(&g, &everyone_but_cy);
        cy.takes(&g, &ana.all_of(&g));
        let said = cy.core.judge_locked_out(&g, true).unwrap().wrote.unwrap();
        bo.takes(&g, &ana.all_of(&g));
        bo.takes(&g, &[said]);
        assert!(bo.core.locked_out_notices(Some(&g))[0].may_rotate);
        let contested = cy.is_contested();
        bo.core.ingest_other(cy.id(), &contested).unwrap();
        let n = bo.core.locked_out_notices(Some(&g));
        assert_eq!(n.len(), 1);
        assert_eq!(n[0].untrusted, Some(Untrusted::Contested));
        assert!(!n[0].may_rotate);
        let why = n[0].why_not.clone().unwrap();
        assert!(
            why.contains("contested") && why.contains("none is offered"),
            "{why}"
        );
        // A writer may still start one by their own choice: it leaves Cy
        // out, and says so.
        let (_, _, left_out) = bo.core.refresh(&g).unwrap();
        assert_eq!(left_out, [cy.id()]);
        assert!(bo.began_an_epoch(&g));
    }

    /// D150 (`hosts.md#storage`): a token is a ticket to be heard, not a
    /// membership. Ana's device serves the space a token was given in, and
    /// what succeeds it, to a token session only where its device proof
    /// names a member it holds as current in the space that stands: not
    /// one taken out by a succession, nor one who left, nor one it knows
    /// to be frozen, nor someone who is no member, nor a session with no
    /// proof, or with one whose keys are not a device of that member's.
    #[test]
    fn a_token_fetches_its_space_only_for_a_current_member() {
        let ([mut ana, mut bo, mut cy, mut dee], g) = a_group_of_four();
        let eve = Person::new();
        ana.meets(&eve);
        let asker = |p: &Person| Asker {
            identity: p.id(),
            key: p.core.keys.device.key(),
            link: *p.core.keys.link.public_key().x25519(),
        };
        for p in [&bo, &cy, &dee] {
            assert!(ana.core.token_member(&g, Some(&asker(p))));
        }
        assert!(!ana.core.token_member(&g, None), "no device proof");
        assert!(!ana.core.token_member(&g, Some(&asker(&eve))), "no member");
        let posing = Asker {
            link: asker(&eve).link,
            ..asker(&bo)
        };
        assert!(!ana.core.token_member(&g, Some(&posing)), "not Bo's device");

        // Ana succeeds the group without Bo: the token's space is the
        // successor now, and Bo is no member of it.
        let store = cardinal_blob::MemStore::new();
        let named = [(cy.id(), WRITER), (dee.id(), READER)];
        let s = ana.core.succeed(&store, &g, &named).unwrap().new;
        assert_eq!(ana.core.current(&g), s);
        assert!(!ana.core.token_member(&g, Some(&asker(&bo))), "taken out");
        assert!(ana.core.token_member(&g, Some(&asker(&cy))));
        assert!(ana.core.token_member(&g, Some(&asker(&dee))));
        bo.syncs(&ana, &g, &store);

        // Cy leaves; Dee's identity is frozen. Judged each time it is asked.
        cy.syncs(&ana, &g, &store);
        let (_, gone) = cy.core.write_entry(&s, vec![SpaceOp::leave()]).unwrap();
        ana.takes(&s, &[gone]);
        assert!(!ana.core.token_member(&g, Some(&asker(&cy))), "left");
        assert!(ana.core.token_member(&g, Some(&asker(&dee))));
        let frozen = dee.recovers_twice();
        assert!(ana.core.ingest_other(dee.id(), &frozen).unwrap());
        assert!(!ana.core.token_member(&g, Some(&asker(&dee))), "frozen");
        dee.syncs(&ana, &g, &store);
    }

    /// D327 (`hosts.md#rendezvous`): Ana's device agrees to be relayed to
    /// a token holder through a host of hers only where she gave that
    /// token out for that host in a space, and the holder's static key is
    /// a device of a member she holds as current there: not someone who is
    /// no member, nor one who left, nor one she knows to be frozen, and
    /// not with another token or through another host.
    #[test]
    fn a_relay_is_agreed_to_only_for_a_current_member_s_device() {
        let ([mut ana, bo, mut cy, dee], g) = a_group_of_four();
        let eve = Person::new();
        ana.meets(&eve);
        let (host, token) = ([0x48; 32], [0x11; 16]);
        let reach = relationship::Reach {
            endpoints: Vec::new(),
            host,
            token,
            extra: Default::default(),
        };
        let me = ana.id();
        ana.core
            .write_entry(&g, vec![relationship::set_reach(&me, &[reach])])
            .unwrap();
        let x = |p: &Person| *p.core.keys.link.public_key().x25519();
        let found = ana.core.relayed_member(&token, &host, &x(&bo));
        let found = found.map(|(who, key, link)| (who, key, *link.x25519()));
        assert_eq!(found, Some((bo.id(), bo.core.keys.device.key(), x(&bo))));
        assert!(ana.core.relayed_member(&token, &host, &x(&cy)).is_some());
        let none =
            |t: &[u8; 16], h: &[u8; 32], p: &Person| ana.core.relayed_member(t, h, &x(p)).is_none();
        assert!(none(&token, &host, &eve), "no member");
        assert!(none(&[0x12; 16], &host, &bo), "another token");
        assert!(none(&token, &[0x49; 32], &bo), "another host");
        assert!(none(&token, &host, &ana), "her own device");

        // Cy leaves; Dee's identity is frozen. Judged each time it is asked.
        let (_, gone) = cy.core.write_entry(&g, vec![SpaceOp::leave()]).unwrap();
        ana.takes(&g, &[gone]);
        assert!(
            ana.core.relayed_member(&token, &host, &x(&cy)).is_none(),
            "left"
        );
        assert!(ana.core.relayed_member(&token, &host, &x(&dee)).is_some());
        let frozen = dee.recovers_twice();
        assert!(ana.core.ingest_other(dee.id(), &frozen).unwrap());
        assert!(
            ana.core.relayed_member(&token, &host, &x(&dee)).is_none(),
            "frozen"
        );
    }

    /// D154 (`identity.md#contested-identities`): a frozen identity has no
    /// current encryption key, so nothing is sealed to it. Once Ana learns
    /// that Dee is frozen she can neither make a group or a relationship
    /// with Dee nor add Dee to one, and is told why; and a succession she
    /// writes carries Dee no more (`spaces.md#a-member-who-can-no-longer-be-trusted`,
    /// "the owner succeeds the space without it"), naming Dee among those
    /// left out.
    #[test]
    fn nothing_is_sealed_to_a_frozen_identity() {
        let ([mut ana, bo, cy, dee], g) = a_group_of_four();
        let frozen = dee.recovers_twice();
        assert!(ana.core.ingest_other(dee.id(), &frozen).unwrap());
        let why = |e: anyhow::Error| {
            let e = e.to_string();
            assert!(e.contains("can no longer be trusted"), "{e}");
            assert!(e.contains("Nothing can be sealed to them"), "{e}");
        };
        let dee_shown = [(dee.id(), "Dee".to_owned())];
        why(ana
            .core
            .create_group("Choir", "Ana", &dee_shown)
            .unwrap_err());
        why(ana.core.add_to_group(&g, &dee_shown).unwrap_err());
        why(ana.core.add_to_space(&g, &[dee.id()], WRITER).unwrap_err());
        why(ana.core.create_relationship(&dee.id()).unwrap_err());
        // whom a frozen member was not is sealed to as before
        assert!(ana.core.encryption_key_of(&bo.id()).is_ok());
        let store = cardinal_blob::MemStore::new();
        let named = [(bo.id(), WRITER), (cy.id(), WRITER), (dee.id(), READER)];
        let done = ana.core.succeed(&store, &g, &named).unwrap();
        assert_eq!(done.left_out, [dee.id()]);
        let sp = ana.core.spaces[&done.new].space.as_ref().unwrap();
        assert_eq!(sp.role_of(&dee.id()), None);
        assert_eq!(sp.role_of(&cy.id()), Some(WRITER));
    }

    /// D146, amended 2026-12-10 (`spaces.md#a-member-who-can-no-longer-be-trusted`,
    /// Distribution `rotate`, interface `refresh`): a writer wraps a new
    /// epoch for no one a frozen member added whom its device did not hold
    /// as a member when it learned of the freeze. Ana, the owner, adds Fay
    /// before Bo learns that Ana is frozen, and Eve after: both additions
    /// stay valid, but Bo's new key reaches Fay and not Eve, `refresh`
    /// names Eve among those it leaves out, and the same holds after a
    /// restart. Nor is Eve's notice of being locked out offered a yes.
    #[test]
    fn whom_a_frozen_member_adds_after_the_freeze_is_given_no_new_key() {
        let ([mut ana, mut bo, mut cy, _dee], g) = a_group_of_four();
        let [mut eve, mut fay] = [Person::new(), Person::new()];
        for p in [&mut ana, &mut bo, &mut cy] {
            p.meets(&eve);
            p.meets(&fay);
        }
        for p in [&mut eve, &mut fay] {
            p.meets(&ana);
            p.meets(&bo);
            p.meets(&cy);
        }
        eve.meets(&fay);
        fay.meets(&eve);
        ana.core
            .add_to_group(&g, &[(fay.id(), "Fay".to_owned())])
            .unwrap();
        bo.takes(&g, &ana.all_of(&g));
        assert!(bo.space(&g).present().contains(&fay.id()));

        // Bo learns that Ana is frozen; Ana's device, which does not know,
        // adds Eve with the parents it has.
        let twice = ana.recovers_twice();
        assert!(bo.core.ingest_other(ana.id(), &twice).unwrap());
        assert!(cy.core.ingest_other(ana.id(), &twice).unwrap());
        ana.core
            .add_to_group(&g, &[(eve.id(), "Eve".to_owned())])
            .unwrap();
        eve.takes(&g, &ana.all_of(&g));
        let hi = eve.says(&g, "hi");
        for who in [&mut bo, &mut cy] {
            who.takes(&g, &ana.all_of(&g));
            who.takes(&g, std::slice::from_ref(&hi));
        }
        assert!(
            bo.space(&g).present().contains(&eve.id()),
            "the addition stays valid"
        );
        assert_eq!(bo.said(&g).last().map(String::as_str), Some("hi"));

        let sorted = |mut v: Vec<[u8; 32]>| {
            v.sort();
            v
        };
        let (fresh, entry, left_out) = bo.core.refresh(&g).unwrap();
        assert_eq!(sorted(left_out), sorted(vec![ana.id(), eve.id()]));
        let all = bo.all_of(&g);
        for (who, opens) in [(&mut fay, true), (&mut eve, false), (&mut cy, true)] {
            who.takes(&g, &ana.all_of(&g));
            who.takes(&g, &all);
            who.takes(&g, std::slice::from_ref(&entry));
            assert_eq!(who.space(&g).current_epoch() == Some(fresh), opens);
        }

        // Eve says she is locked out: a new key would leave her out too.
        let said = eve.core.judge_locked_out(&g, true).unwrap().wrote.unwrap();
        cy.takes(&g, &[said]);
        let n = cy.core.locked_out_notices(Some(&g));
        assert_eq!(n.len(), 1);
        assert_eq!((n[0].who, n[0].untrusted), (eve.id(), None));
        assert!(!n[0].may_rotate);
        let why = n[0].why_not.clone().unwrap();
        assert!(
            why.contains("added by someone who can no longer be trusted")
                && why.contains("none is offered"),
            "{why}"
        );

        // What Bo's device held when it learned of the freeze outlasts a
        // restart.
        bo.restarts();
        let (_, _, left_out) = bo.core.refresh(&g).unwrap();
        assert_eq!(sorted(left_out), sorted(vec![ana.id(), eve.id()]));
    }

    /// `spaces.md`, "A writer MAY also rotate at any other time": with no
    /// notice anywhere, a writer's `refresh` is an ordinary `rotate` that
    /// every member opens; a reader's is refused; and nothing rotates by
    /// itself.
    #[test]
    fn a_writer_may_refresh_with_no_notice() {
        let ([mut ana, mut bo, mut cy, mut dee], g) = a_group_of_four();
        let before = bo.space(&g).current_epoch().unwrap();
        for who in [&mut ana, &mut bo, &mut cy, &mut dee] {
            assert!(who.core.locked_out_notices(Some(&g)).is_empty());
            assert!(who.core.locked_out_here().is_empty());
            assert!(who.core.rotate_if_due(&g).unwrap().is_none());
        }
        let refused = dee.core.refresh(&g).unwrap_err().to_string();
        assert!(refused.contains("Only a writer"), "{refused}");

        let (fresh, entry, left_out) = bo.core.refresh(&g).unwrap();
        assert_ne!(fresh, before);
        assert!(left_out.is_empty());
        assert!(bo.began_an_epoch(&g));
        bo.says(&g, "under the new key");
        let all = bo.all_of(&g);
        for who in [&mut ana, &mut cy, &mut dee] {
            who.takes(&g, std::slice::from_ref(&entry));
            who.takes(&g, &all);
            assert_eq!(who.space(&g).current_epoch(), Some(fresh));
            assert!(who.said(&g).contains(&"under the new key".to_owned()));
            let j = who.core.judge_locked_out(&g, true).unwrap();
            assert!(j.newly.is_none() && j.wrote.is_none());
        }
    }

    /// Epochs begun without Ana, and then one with her: each gives the key of
    /// the one before only, and all of it opens however it is ordered, few or
    /// many, with nothing more coming.
    #[test]
    fn the_keys_of_epochs_open_one_another_in_any_order() {
        for (n, newest_first) in [(1, false), (1, true), (20, false), (20, true)] {
            let ([mut ana, mut bo, cy], g) = family();
            let admin = SpaceOp::add_member(bo.id(), ADMIN);
            let admin = ana.core.write_entry(&g, vec![admin]).unwrap().1;
            bo.takes(&g, &[admin]);
            let without = [bo.enc(), cy.enc()];
            let everyone = [ana.enc(), bo.enc(), cy.enc()];
            let mut came = Vec::new();
            for to in [&without[..], &without[..], &everyone[..]] {
                came.push(bo.begins_an_epoch(&g, to));
                came.extend((0..n).map(|i| bo.says(&g, &format!("{i}"))));
            }
            if newest_first {
                came.reverse();
            }
            let told = ana.core.ingest_space(g, &came).unwrap();
            assert_eq!(told.complete, came.len());
            assert!(ana.core.spaces[&g].pending.is_empty());
            assert_eq!(ana.said(&g), bo.said(&g));
        }
    }

    /// A device Ana's copy of Bo's log does not list yet begins an epoch, and
    /// Bo writes in it: once the log comes, the epoch's entry is taken and
    /// what it opens with it, with nothing more coming in the space.
    #[test]
    fn what_a_log_that_comes_late_brings_the_key_of_is_opened() {
        for n in [1, 20] {
            let ([mut ana, mut bo, cy], g) = family();
            let admin = SpaceOp::add_member(bo.id(), ADMIN);
            let admin = ana.core.write_entry(&g, vec![admin]).unwrap().1;
            bo.takes(&g, &[admin]);
            let mut laptop = bo.second_device();
            laptop.takes(&g, &bo.all_of(&g));
            let everyone = [ana.enc(), bo.enc(), cy.enc()];
            let mut came = vec![laptop.begins_an_epoch(&g, &everyone)];
            bo.takes(&g, &came);
            came.extend((0..n).map(|i| bo.says(&g, &format!("in it {i}"))));
            let before = ana.said(&g).len();
            let told = ana.core.ingest_space(g, &came).unwrap();
            assert_eq!((told.complete, told.unlisted.len()), (0, 1));
            assert_eq!(ana.core.spaces[&g].pending.len(), n);
            let log = bo.log();
            ana.core.ingest_other(bo.id(), &log).unwrap();
            assert_eq!(ana.core.take_late(), [g]);
            assert!(ana.core.spaces[&g].pending.is_empty());
            assert_eq!(ana.said(&g).len(), before + n);
            assert_eq!(ana.said(&g), bo.said(&g));
        }
    }

    /// What of `objects` is new to a holder is stored, and then everything it
    /// holds is read again from nothing, as at each start. Taking entries
    /// into the open space is held against this.
    fn reads_all_again(core: &mut Core, space: &SpaceId, objects: &[Vec<u8>]) -> Ingested {
        let first = !core.spaces.contains_key(space);
        core.open_space(*space).unwrap();
        let ident = core.identity.as_ref().unwrap();
        let keys = ident.key_refs();
        let h = core.spaces.get_mut(space).unwrap();
        let (mut fresh, mut items) = (Vec::new(), Vec::new());
        for bytes in objects {
            let sid = *blake3::hash(bytes).as_bytes();
            let held = h.set.contains_id(&sid) || h.failed.ids.contains(&sid);
            if held || items.iter().any(|(s, _)| *s == sid) {
                continue;
            }
            match SealedEntry::decode(bytes) {
                Ok(s) => {
                    fresh.push(s);
                    items.push((sid, bytes.clone()));
                }
                Err(_) => h.failed.note(sid),
            }
        }
        let mut out = Ingested {
            new: fresh.len(),
            ..Ingested::default()
        };
        let mut again = false;
        if !fresh.is_empty() || objects.is_empty() {
            h.persist(&items).unwrap();
            h.rebuild(fresh, &keys, &core.logs);
            if h.fetching {
                h.whole_again();
            } else if h.light().is_some_and(|l| l.stale.is_some()) {
                h.fetch_whole();
                again = true;
            }
            let came = |s: &SealedEntry| items.iter().any(|(sid, _)| *sid == s.sealed_id());
            again |= h.pending.iter().any(came);
        }
        h.came(first, out.new > 0);
        let unlisted = h.take_unlisted();
        out.missing_parents = unlisted.is_empty() && (h.is_waiting() || again);
        core.settle(space);
        for a in unlisted {
            let label = identity_log_label(&a);
            let heads = core.heads(&label);
            out.unlisted.push((label, heads));
        }
        out
    }

    /// Everything a device holds, knows and shows of a space, by name: what
    /// has an order in it, the rest sorted.
    fn all_told(core: &Core, space: &SpaceId) -> Vec<(&'static str, Vec<String>)> {
        fn id(id: impl AsRef<[u8]>) -> String {
            hex::encode(&id.as_ref()[..5])
        }
        fn list<T: AsRef<[u8]>>(it: impl IntoIterator<Item = T>) -> Vec<String> {
            it.into_iter().map(id).collect()
        }
        fn sorted<T: AsRef<[u8]>>(it: impl IntoIterator<Item = T>) -> Vec<String> {
            let mut v = list(it);
            v.sort();
            v
        }
        fn one(it: impl std::fmt::Debug) -> Vec<String> {
            vec![format!("{it:?}")]
        }
        let h = &core.spaces[space];
        let sids = |v: &[SealedEntry]| sorted(v.iter().map(|s| s.sealed_id()));
        let mut out = vec![
            ("held", sorted(h.locs.keys())),
            ("set", one(h.set_len())),
            ("no key yet", sids(&h.pending)),
            ("of other spaces", sids(&h.foreign)),
            ("waiting", one((h.is_waiting(), h.fetching))),
            ("genesis", one(h.genesis_waits)),
            ("epochs reached", one(&h.reached)),
            ("arrivals", one(&h.arrivals)),
            ("locked out", one(h.locked.is_some())),
            ("lacking", sorted(&h.lacking)),
            ("next key without", one(h.leave_out)),
            ("next key for", {
                sorted(h.member_keys.iter().map(|k| k.fingerprint()))
            }),
        ];
        let Some(sp) = h.space.as_ref() else {
            return out;
        };
        let v = sp.validity();
        let said = relationship::messages(sp);
        let me = core.me().unwrap();
        let review = core.awaiting_review_of(space, &me);
        out.extend([
            ("log order", list(sp.dag().log_order())),
            ("held back", sorted(sp.dag().held())),
            ("sealed", sorted(sp.sealed_entries().map(|(id, _)| id))),
            ("valid", sorted(&v.valid)),
            ("signed", sorted(&v.author_ok)),
            ("unwitnessed", sorted(&v.unwitnessed)),
            ("past a cut", sorted(&v.held)),
            ("members", one(&v.members)),
            ("state", one(sp.state().canonical())),
            ("applied", list(sp.state().applied())),
            ("heads", list(sp.heads())),
            ("epoch", one(sp.current_epoch())),
            ("keys", sorted(sp.keyring().iter().map(|k| k.id()))),
            ("shown", list(sp.shown_order())),
            ("said", said.iter().map(|m| m.text.clone()).collect()),
            ("read", one(core.read_here(space, &said))),
            ("light", {
                // that its state is stale, not which of several reasons it
                // met first; and reading again counts as held by id what
                // has just come back whole
                let l = sp.light();
                let l = l.map(|mut l| {
                    l.by_id = 0;
                    (l.stale.take().is_some(), l)
                });
                l.map_or(Vec::new(), |(stale, l)| {
                    let l = format!("stale: {stale}, {l:?}");
                    l.split(", ").map(str::to_string).collect()
                })
            }),
            ("review", list(review.values().flatten())),
        ]);
        out
    }

    /// That the two say the same; if not, which part, and how it differs.
    #[track_caller]
    fn the_same(
        one: Vec<(&'static str, Vec<String>)>,
        other: Vec<(&'static str, Vec<String>)>,
        at: &str,
    ) {
        let less = |a: &[String], b: &[String]| -> Vec<String> {
            let only = a.iter().filter(|x| !b.contains(x));
            only.map(|x| x.chars().take(400).collect()).collect()
        };
        let mut differ = Vec::new();
        for ((name, a), (_, b)) in one.iter().zip(&other) {
            if a != b {
                let (only_a, only_b) = (less(a, b), less(b, a));
                let from = a.iter().zip(b).position(|(a, b)| a != b);
                differ.push(format!(
                    "{name}: {} and {}, from {from:?}; only {only_a:?}; only {only_b:?}",
                    a.len(),
                    b.len()
                ));
            }
        }
        assert!(differ.is_empty(), "{at}:\n{}", differ.join("\n"));
        assert_eq!(one.len(), other.len(), "{at}");
    }

    /// The entries a device could not check for want of a listing, and what
    /// it will not fetch again: known until it starts again.
    fn told_until_a_restart(core: &Core, space: &SpaceId) -> [Vec<[u8; 32]>; 2] {
        let h = &core.spaces[space];
        let mut both = [
            h.unchecked.iter().map(|s| s.sealed_id()).collect(),
            h.failed.ids.iter().copied().collect::<Vec<_>>(),
        ];
        both.iter_mut().for_each(|v| v.sort());
        both
    }

    /// What is to come up while [`taken_in_both_ways`] runs.
    const TO_COME_UP: [&str; 10] = [
        "many at once",
        "no key yet",
        "no parents yet",
        "not listed yet",
        "a check failed",
        "another space's",
        "told of late",
        "unwitnessed",
        "a light holder",
        "fetched whole again",
    ];

    /// Bo, on two devices, and Cy write in a group Ana is in, mostly apart,
    /// and Ana's device gets it in lots of any size, out of order, with some
    /// of it missing until later, junk among it, and their identity logs
    /// late: epochs whose keys come after what is sealed under them, a
    /// device not listed yet, one removed whose work then waits for a
    /// `keep`. A copy of her device gets the same and reads all it holds
    /// again each time. After each lot the two are the same in everything.
    fn taken_in_both_ways(seed: u64) -> BTreeSet<&'static str> {
        let mut came_up = BTreeSet::new();
        let mut note = |what, is: bool| {
            assert!(TO_COME_UP.contains(&what));
            if is {
                came_up.insert(what);
            }
        };
        let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let mut below = move |n: usize| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x % n as u64) as usize
        };
        let ([mut ana, mut bo, mut cy], g) = family();
        let admin = SpaceOp::add_member(bo.id(), ADMIN);
        let admin = ana.core.write_entry(&g, vec![admin]).unwrap().1;
        if seed % 4 == 0 {
            // beside what Ana is about to hold by id only
            let c = relationship::conversation(cy.space(&g)).unwrap();
            let early = relationship::create_message(c, "not seen yet");
            cy.core.write_entry(&g, vec![early]).unwrap();
        }
        if seed % 2 == 0 {
            let store = cardinal_blob::MemStore::new();
            ana.core.go_light(&store, &g).unwrap();
        }
        bo.takes(&g, &[admin]);
        let choir = ana.core.create_group("Choir", "Ana", &[]).unwrap();
        let foreign = ana.space(&choir).sealed(&choir).unwrap().encode();
        // what Bo's log says of the second device has not reached Ana
        let known = bo.log().len();
        let laptop = bo.second_device();
        let bos = bo.id();
        let mut news: Vec<([u8; 32], Vec<u8>)> = bo
            .log()
            .split_off(known)
            .into_iter()
            .map(|e| (bos, e))
            .collect();
        for (_, e) in &news {
            cy.core.ingest_other(bos, std::slice::from_ref(e)).unwrap();
        }
        let mut writers = [bo, laptop, cy];
        let all = writers[0].all_of(&g);
        writers[1..].iter_mut().for_each(|w| w.takes(&g, &all));

        let dir = tempfile::tempdir().unwrap();
        let copied = std::process::Command::new("cp")
            .arg("-a")
            .arg(ana._dir.path().join("."))
            .arg(dir.path())
            .status();
        assert!(copied.unwrap().success());
        let copy = Paths::at(dir.path());
        let mut twin = Core::load(&copy, ana.core.keys.clone()).unwrap();
        let same = |ana: &Core, twin: &Core, at: &str| {
            let at = format!("seed {seed}, {at}: taken in, and read whole");
            the_same(all_told(ana, &g), all_told(twin, &g), &at);
        };
        same(&ana.core, &twin, "at first");

        // each that came is held, or waits for a listing, or failed a check
        let none_lost = |ana: &Core, given: &std::collections::HashSet<[u8; 32]>| {
            let not_held = told_until_a_restart(ana, &g).concat();
            let held = |sid: &&[u8; 32]| ana.has(&g, sid) || not_held.contains(sid);
            let lost: Vec<_> = given.iter().filter(|s| !held(s)).collect();
            let fetching = ana.spaces[&g].fetching;
            assert!(
                fetching || lost.is_empty(),
                "seed {seed}: {lost:?} are lost"
            );
        };

        let sid = |b: &[u8]| *blake3::hash(b).as_bytes();
        let mut given: std::collections::HashSet<[u8; 32]> =
            ana.all_of(&g).iter().map(|b| sid(b)).collect();
        // what a light holder holds by id is not given again until it asks
        let by_id = ana.space(&g).held_by_id();
        given.extend(by_id.iter().copied());
        let removed_in = 1 + below(3);
        for round in 0..5 {
            for step in 0..15 + below(40) {
                let w = below(3);
                let conversation = relationship::conversation(writers[w].space(&g)).unwrap();
                let ops = match below(20) {
                    0 => vec![group::rename(conversation, &format!("Name {round} {step}"))],
                    1 => {
                        let mine = relationship::messages(writers[w].space(&g));
                        let mine = mine.iter().filter(|m| m.author == writers[w].id());
                        mine.last()
                            .map(|m| SpaceOp::delete(m.id))
                            .into_iter()
                            .collect()
                    }
                    // someone nobody here knows, which holds up new epochs
                    2 if w < 2 && round == 4 => vec![SpaceOp::add_member([seed as u8; 32], READER)],
                    3 if w == 2 && round == 3 => vec![SpaceOp::leave()],
                    4 if w == 2 => {
                        let moved = writers[2].changes_key();
                        let taken = writers[2]
                            .core
                            .ingest_identity(std::slice::from_ref(&moved), None);
                        assert!(taken.unwrap().changed);
                        let who = writers[2].id();
                        for other in &mut writers[..2] {
                            other
                                .core
                                .ingest_other(who, std::slice::from_ref(&moved))
                                .unwrap();
                        }
                        news.push((who, moved));
                        vec![relationship::create_message(conversation, "with a new key")]
                    }
                    5 | 6 if w < 2 => {
                        let everyone = [ana.enc(), writers[0].enc(), writers[2].enc()];
                        writers[w].begins_an_epoch(&g, &everyone);
                        vec![]
                    }
                    _ => {
                        let text = format!("{w} says {round} {step}");
                        vec![relationship::create_message(conversation, &text)]
                    }
                };
                if !ops.is_empty() {
                    // one who has left, or waits for a log, writes nothing
                    let _ = writers[w].core.write_entry(&g, ops);
                }
                if below(12) == 0 {
                    let all = writers[below(3)].all_of(&g);
                    writers[w].takes(&g, &all);
                }
            }
            if round == removed_in {
                let device = writers[1].core.keys.device.key();
                let bo = &mut writers[0];
                let removal = bo
                    .log_copy()
                    .remove_key(&bo.root, &device)
                    .unwrap()
                    .encode();
                bo.core
                    .ingest_identity(std::slice::from_ref(&removal), None)
                    .unwrap();
                writers[2]
                    .core
                    .ingest_other(bos, std::slice::from_ref(&removal))
                    .unwrap();
                news.push((bos, removal));
            } else if round == removed_in + 1 {
                // Bo keeps some of what the removed device wrote
                let key = writers[1].core.keys.space_key();
                let bo = &mut writers[0];
                let lost: Vec<EntryId> = bo
                    .space(&g)
                    .validity()
                    .unwitnessed
                    .iter()
                    .copied()
                    .collect();
                if !lost.is_empty() {
                    let keep = SpaceOp::keep(key, &[lost[below(lost.len())]]);
                    let ident = bo.core.identity.as_ref().unwrap();
                    let h = bo.core.spaces.get_mut(&g).unwrap();
                    h.write_keeps(ident, &bo.core.keys, vec![keep]).unwrap();
                }
            }

            let last = round == 4;
            let mut lot: Vec<Vec<u8>> = writers.iter().flat_map(|w| w.all_of(&g)).collect();
            if ana.core.spaces[&g].fetching {
                note("fetched whole again", true);
                by_id.iter().for_each(|id| {
                    given.remove(id);
                });
            }
            lot.sort();
            lot.dedup();
            lot.retain(|b| !given.contains(&sid(b)) && (last || below(6) != 0));
            for i in (1..lot.len()).rev() {
                lot.swap(i, below(i + 1));
            }
            // junk: a ciphertext changed, a key nobody has, another space's
            for n in 0..below(4).min(lot.len()) {
                let r = Record::decode(&lot[n]).unwrap();
                let mut c = r.bytes(3).unwrap().to_vec();
                c[0] ^= 1;
                let r = r.without(&[3]).with(3, c);
                let junk = match below(3) {
                    0 => r.encode(),
                    1 => r.without(&[1]).with(1, [round as u8; 16]).encode(),
                    _ => foreign.clone(),
                };
                lot.insert(below(lot.len()), junk);
            }
            while !lot.is_empty() || (last && !news.is_empty()) {
                if !news.is_empty() && (below(3) == 0 || lot.is_empty()) {
                    let (who, e) = news.remove(0);
                    let e = [e];
                    let a = ana.core.ingest_other(who, &e).unwrap();
                    assert_eq!(a, twin.ingest_other(who, &e).unwrap());
                    let mut late = [ana.core.take_late(), twin.take_late()];
                    late.iter_mut().for_each(|l| l.sort());
                    assert_eq!(late[0], late[1], "seed {seed}, round {round}: told of late");
                    note("told of late", !late[0].is_empty());
                    same(&ana.core, &twin, "after a log");
                    reads_all_again(&mut twin, &g, &[]);
                    same(&ana.core, &twin, "after a log, and reading again");
                    none_lost(&ana.core, &given);
                    continue;
                }
                let n = match below(3) {
                    0 => 1 + below(16),
                    _ => 17 + below(60),
                };
                let some: Vec<Vec<u8>> = lot.drain(..n.min(lot.len())).collect();
                given.extend(some.iter().map(|b| sid(b)));
                note("many at once", some.len() > 16);
                let a = ana.core.ingest_space(g, &some).unwrap();
                let b = reads_all_again(&mut twin, &g, &some);
                let at = format!("round {round}, {} at once", some.len());
                assert_eq!(a.new, b.new, "seed {seed}, {at}");
                assert_eq!(a.missing_parents, b.missing_parents, "seed {seed}, {at}");
                let logs = |i: Ingested| i.unlisted.into_iter().collect::<BTreeMap<_, _>>();
                let (a, b) = (logs(a), logs(b));
                assert_eq!(a, b, "seed {seed}, {at}: whose logs to get");
                same(&ana.core, &twin, &at);
                none_lost(&ana.core, &given);
                let told = told_until_a_restart(&ana.core, &g);
                assert_eq!(told, told_until_a_restart(&twin, &g), "seed {seed}, {at}");
                let h = &ana.core.spaces[&g];
                note("no key yet", !h.pending.is_empty());
                note("no parents yet", h.is_waiting());
                note("not listed yet", !told[0].is_empty());
                note("a check failed", !told[1].is_empty());
                note("another space's", !h.foreign.is_empty());
                note(
                    "unwitnessed",
                    !ana.space(&g).validity().unwitnessed.is_empty(),
                );
                note("a light holder", h.light().is_some());
            }
            // Ana answers, beside what is still on its way
            let before: Vec<Vec<u8>> = ana.all_of(&g);
            let c = relationship::conversation(ana.space(&g)).unwrap();
            let op = relationship::create_message(c, &format!("Ana in round {round}"));
            if ana.core.write_entry(&g, vec![op]).is_ok() {
                let mut hers = ana.all_of(&g);
                hers.retain(|b| !before.contains(b));
                given.extend(hers.iter().map(|b| sid(b)));
                reads_all_again(&mut twin, &g, &hers);
                same(&ana.core, &twin, "after her own");
                writers.iter_mut().for_each(|w| w.takes(&g, &hers));
            }
        }
        // and both as they are read at the next start
        let live = all_told(&ana.core, &g);
        ana.restarts();
        let twin = Core::load(&copy, ana.core.keys.clone()).unwrap();
        same(&ana.core, &twin, "after a restart");
        let at = format!("seed {seed}: as it was, and read again");
        the_same(live, all_told(&ana.core, &g), &at);
        came_up
    }

    /// Entries that come together are taken into the open space, few or
    /// many: nothing there may wait to be put right by all being read again.
    #[test]
    fn what_comes_together_leaves_what_reading_all_again_does() {
        // Keys are random, so what comes up varies: 4 seeds, and more until
        // everything has.
        let mut came_up = BTreeSet::new();
        for seed in 1..=40 {
            came_up.extend(taken_in_both_ways(seed));
            if seed >= 4 && came_up.len() == TO_COME_UP.len() {
                return;
            }
        }
        panic!("of {TO_COME_UP:?} only {came_up:?} came up");
    }

    // ---- Deleted spaces (`spaces.md#deleting-a-space`, D369) ----

    impl Person {
        /// A space of an application this person starts and lists as
        /// `name`.
        fn starts_list(&mut self, name: &str) -> SpaceId {
            let list = self.core.create_app_space([9; 32], Vec::new()).unwrap();
            self.in_account(vec![account::create_space(&list, name)]);
            list
        }

        fn in_account(&mut self, ops: Vec<SpaceOp>) {
            let account = self.core.account_id().unwrap();
            self.core.write(&account, ops).unwrap();
        }

        /// Deletes `space`, as the service writes it.
        fn deletes(&mut self, space: &SpaceId) {
            let op = crate::deleted::deletion_of(&self.core, space);
            self.in_account(vec![op]);
        }

        /// Takes what `other`, a device of theirs, holds of `space`.
        fn hears_of(&mut self, other: &Person, space: &SpaceId) {
            self.takes(space, &other.all_of(space));
        }

        fn hears_account(&mut self, other: &Person) {
            let account = other.core.account_id().unwrap();
            self.hears_of(other, &account);
        }
    }

    /// Ana's phone and laptop, both with a list only she is in, and Bo,
    /// whom she has a relationship with.
    fn with_a_list() -> ([Person; 3], SpaceId, SpaceId) {
        let (mut phone, mut bo) = (Person::new(), Person::new());
        phone.meets(&bo);
        bo.meets(&phone);
        let (rel, genesis) = phone.core.create_relationship(&bo.id()).unwrap();
        bo.core.accept_relationship(&genesis, &phone.id()).unwrap();
        let regard = cardinal_space::account::Regard::default();
        let contact = account::create_contact(&bo.id(), "Bo", &rel, regard);
        phone.in_account(vec![contact]);
        let list = phone.starts_list("Shopping");
        let mut laptop = phone.second_device();
        laptop.hears_of(&phone, &rel);
        laptop.hears_of(&phone, &list);
        bo.core.ingest_other(phone.id(), &phone.log()).unwrap();
        assert!(phone.core.is_joined(&list) && laptop.core.is_joined(&list));
        ([phone, laptop, bo], list, rel)
    }

    /// One only the person is in: hidden on each device of theirs that
    /// hears of it, with nothing written in it, and back on each once one
    /// takes the deletion away. A device that does not hold it takes it
    /// from nobody while it stands.
    #[test]
    fn a_deleted_list_is_hidden_and_comes_back_on_every_device() {
        let ([mut phone, mut laptop, _], list, _) = with_a_list();
        let heads = phone.core.heads(&list);
        phone.deletes(&list);
        assert!(phone.core.is_deleted(&list) && !phone.core.is_joined(&list));
        assert_eq!(phone.core.heads(&list), heads, "nobody is there to be told");
        assert_eq!(phone.core.back_from_deletion(&list), Back::Whole);
        assert!(laptop.core.is_joined(&list));
        laptop.hears_account(&phone);
        assert!(laptop.core.is_deleted(&list) && !laptop.core.is_joined(&list));
        // they go on exchanging it
        laptop.hears_of(&phone, &list);
        assert!(!laptop.core.refuses(&list));

        // a device without it, as one that erased it or is new
        let mut tablet = phone.second_device();
        assert!(tablet.core.refuses(&list));
        let all = phone.all_of(&list);
        assert!(tablet.core.ingest_space(list, &all).is_err());
        assert!(!tablet.core.spaces.contains_key(&list));
        assert!(!tablet.core.listed_in_account().contains(&list));

        let node = laptop.core.deletions()[0].node;
        laptop.in_account(vec![SpaceOp::delete(node)]);
        phone.hears_account(&laptop);
        assert!(phone.core.is_joined(&list) && laptop.core.is_joined(&list));
        tablet.hears_account(&laptop);
        tablet.takes(&list, &all);
        assert!(tablet.core.is_joined(&list));
    }

    /// The laptop shares the list while the phone deletes it: it is there.
    #[test]
    fn a_list_shared_meanwhile_is_not_deleted() {
        let ([mut phone, mut laptop, bo], list, _) = with_a_list();
        laptop.meets(&bo);
        let add = laptop.core.add_to_space(&list, &[bo.id()], WRITER).unwrap();
        phone.deletes(&list);
        assert!(phone.core.is_deleted(&list));
        phone.takes(&list, &[add]);
        assert!(!phone.core.is_deleted(&list) && phone.core.is_joined(&list));
        laptop.hears_account(&phone);
        assert!(!laptop.core.is_deleted(&list) && laptop.core.is_joined(&list));
        assert!(laptop.core.in_with_others(&list));
    }

    /// Of one others are in, the deletion stands once the leave is there. An
    /// offer of it there was does not matter; a new one does, until the
    /// person says no, on a device that holds it and on one that does not.
    #[test]
    fn a_list_left_is_deleted_until_it_is_offered_anew() {
        let ([mut phone, _, mut bo], _, rel) = with_a_list();
        let list = bo.starts_list("Bo's list");
        let ana = phone.id();
        let add = |bo: &mut Person| {
            bo.core.add_to_space(&list, &[ana], WRITER).unwrap();
            let offer =
                cardinal_space::group::create_offer_of(&list, "Bo's list", Profile::Named([9; 32]));
            bo.core.write_entry(&rel, vec![offer]).unwrap();
        };
        add(&mut bo);
        phone.hears_of(&bo, &rel);
        phone.hears_of(&bo, &list);
        phone.in_account(vec![account::create_space(&list, "Bo's list")]);
        assert!(phone.core.is_joined(&list) && phone.core.in_with_others(&list));

        phone.deletes(&list);
        assert!(!phone.core.is_deleted(&list), "she is in it still");
        let me = phone.id();
        phone
            .core
            .write_entry(&list, relationship::leave_ops(&me))
            .unwrap();
        let gone = phone.core.account_ops_erasing(&list);
        assert_eq!(gone.len(), 1, "its space node");
        phone.in_account(gone);
        assert!(phone.core.is_deleted(&list));
        assert_eq!(phone.core.back_from_deletion(&list), Back::Ask);
        let tablet = |phone: &mut Person| {
            let mut tablet = phone.second_device();
            tablet.hears_of(phone, &rel);
            tablet
        };
        assert!(tablet(&mut phone).core.refuses(&list));

        // Bo adds her again
        bo.hears_of(&phone, &list);
        add(&mut bo);
        phone.hears_of(&bo, &rel);
        phone.hears_of(&bo, &list);
        assert!(!phone.core.is_deleted(&list) && !phone.core.is_joined(&list));
        assert!(!tablet(&mut phone).core.refuses(&list), "it is shown her");
        phone.in_account(vec![account::create_declined(&list, "Bo's list")]);
        assert!(phone.core.is_deleted(&list));
        assert!(tablet(&mut phone).core.refuses(&list));
    }

    /// A successor made by a device that had not heard of the deletion is
    /// deleted too, and one whose person was taken out of it can be cleared
    /// away.
    #[test]
    fn what_came_after_a_deleted_list_and_what_ended_are_deleted_too() {
        let ([mut phone, mut laptop, bo], list, _) = with_a_list();
        laptop.meets(&bo);
        phone.deletes(&list);
        let store = cardinal_blob::MemStore::new();
        laptop.core.add_to_space(&list, &[bo.id()], WRITER).unwrap();
        let next = laptop.core.succeed(&store, &list, &[]).unwrap().new;
        phone.syncs(&laptop, &list, &store);
        phone.takes(&next, &laptop.all_of(&next));
        phone.core.follow(&store);
        assert_eq!(phone.core.current(&list), next);
        assert!(phone.core.is_deleted(&next) && phone.core.is_deleted(&list));
        // the deletion does not name it, and does on a device without it
        // once whoever erases it has written so
        assert!(!phone.core.deletions()[0].spaces.contains(&next));
        phone.deletes(&next);
        let said = phone.core.deletions();
        assert!(said.iter().any(|r| r.spaces == [next, list]));

        // Bo was in the first, and is taken out: his ended
        let mut bo = bo;
        bo.core.ingest_other(laptop.id(), &laptop.log()).unwrap();
        bo.syncs(&laptop, &list, &store);
        bo.in_account(vec![account::create_space(&list, "Shopping")]);
        assert!(bo.space(&list).ended() && bo.core.is_joined(&list));
        assert!(!bo.core.in_with_others(&list));
        bo.deletes(&list);
        assert!(bo.core.is_deleted(&list) && !bo.core.is_joined(&list));
        assert_eq!(bo.core.back_from_deletion(&list), Back::Read);
    }

    /// `spaces.md#holding-a-space`: Bo's list went on in a successor before
    /// Ana left it. Added to that again she is asked, on the device she left
    /// on, on one that was away and listed the successor as it followed,
    /// before it heard that she had left, and on one that hears it all at
    /// once; and once she says yes it is hers on each, deletion or no.
    #[test]
    fn a_list_left_after_it_went_on_is_not_entered_by_following() {
        let ([mut phone, mut laptop, mut bo], _, rel) = with_a_list();
        let stores = [(); 4].map(|_| cardinal_blob::MemStore::new());
        let list = bo.starts_list("Bo's list");
        let ana = phone.id();
        let offers = |bo: &mut Person, id: &SpaceId| {
            let offer =
                cardinal_space::group::create_offer_of(id, "Bo's list", Profile::Named([9; 32]));
            bo.core.write_entry(&rel, vec![offer]).unwrap();
        };
        bo.core.add_to_space(&list, &[ana], WRITER).unwrap();
        offers(&mut bo, &list);
        phone.hears_of(&bo, &rel);
        phone.hears_of(&bo, &list);
        phone.in_account(vec![account::create_space(&list, "Bo's list")]);
        phone.core.write_entry(&list, Vec::new()).unwrap();
        for d in [&mut laptop, &mut bo] {
            d.hears_of(&phone, &list);
        }
        laptop.hears_account(&phone);
        laptop.hears_of(&bo, &rel);
        assert!(phone.core.is_joined(&list) && laptop.core.is_joined(&list));
        let mut tablet = phone.second_device();
        tablet.hears_of(&phone, &rel);
        tablet.hears_of(&phone, &list);
        bo.core.ingest_other(ana, &tablet.log()).unwrap();
        laptop.core.ingest_identity(&tablet.log(), None).unwrap();

        let next = bo.core.succeed(&stores[0], &list, &[(ana, READER)]);
        let next = next.unwrap().new;
        phone.syncs(&bo, &list, &stores[1]);
        laptop.syncs(&bo, &list, &stores[2]);
        for d in [&phone, &laptop] {
            assert!(d.core.is_joined(&next), "followed, and listed by each");
        }
        phone.deletes(&next);
        phone
            .core
            .write_entry(&next, relationship::leave_ops(&ana))
            .unwrap();
        let gone = [next, list].map(|s| phone.core.account_ops_erasing(&s));
        phone.in_account(gone.concat());
        assert!(phone.core.is_deleted(&next) && phone.core.is_deleted(&list));

        bo.hears_of(&phone, &next);
        bo.core.add_to_space(&next, &[ana], WRITER).unwrap();
        offers(&mut bo, &next);
        phone.syncs(&bo, &next, &stores[1]);
        laptop.syncs(&bo, &next, &stores[2]);
        tablet.syncs(&bo, &list, &stores[3]);
        tablet.syncs(&bo, &next, &stores[3]);
        for d in [&mut phone, &mut laptop, &mut tablet] {
            d.hears_of(&bo, &rel);
        }
        tablet.hears_account(&phone);
        laptop.hears_account(&phone);
        for d in [&mut phone, &mut tablet] {
            d.hears_account(&laptop);
        }
        for (d, store) in [&mut phone, &mut laptop, &mut tablet]
            .into_iter()
            .zip(&stores[1..])
        {
            d.core.follow(store);
            assert!(!d.core.is_joined(&next), "she has not said yes");
            assert!(!d.core.is_deleted(&next), "and is asked");
        }

        // her yes, while the deletion is there still, as where it is lifted
        // on another device
        laptop.core.write_entry(&next, Vec::new()).unwrap();
        for d in [&mut phone, &mut tablet] {
            d.hears_of(&laptop, &next);
        }
        for d in [&phone, &laptop, &tablet] {
            assert!(d.core.is_joined(&next) && !d.core.is_deleted(&next));
            assert!(d.core.in_with_others(&next));
        }
    }

    /// The same of a group, which nothing deletes: Cy left what the family
    /// went on in, and is added again.
    #[test]
    fn a_group_left_after_it_went_on_is_not_entered_by_following() {
        let ([mut ana, bo, mut cy], g) = family();
        let stores = [(); 3].map(|_| cardinal_blob::MemStore::new());
        let named = [(bo.id(), WRITER), (cy.id(), WRITER)];
        cy.lists(&g);
        let mut tablet = cy.second_device();
        tablet.hears_of(&cy, &g);
        ana.core.ingest_other(cy.id(), &tablet.log()).unwrap();
        let s = ana.core.succeed(&stores[0], &g, &named).unwrap().new;
        cy.syncs(&ana, &g, &stores[1]);
        assert!(cy.core.is_joined(&s));
        cy.core
            .write_entry(&s, relationship::leave_ops(&cy.id()))
            .unwrap();
        let gone = [s, g].map(|s| cy.core.account_ops_erasing(&s));
        cy.in_account(gone.concat());
        // his tablet hears of the succession first, and lists it
        tablet.syncs(&ana, &g, &stores[2]);
        assert!(tablet.core.is_joined(&s));
        ana.takes(&s, &cy.set_of(&s));
        let shown = [(cy.id(), "Cy".to_owned())];
        ana.core.add_to_group(&s, &shown).unwrap();
        cy.syncs(&ana, &s, &stores[1]);
        tablet.syncs(&ana, &s, &stores[2]);
        tablet.hears_account(&cy);
        cy.hears_account(&tablet);
        for (d, store) in [(&mut cy, &stores[1]), (&mut tablet, &stores[2])] {
            d.core.follow(store);
            let sp = d.space(&s);
            assert!(sp.role_of(&d.id()).is_some() && !sp.has_left(&d.id()));
            assert!(!d.core.is_joined(&s), "he has not said yes");
        }
        cy.core.write_entry(&s, Vec::new()).unwrap();
        tablet.hears_of(&cy, &s);
        assert!(cy.core.is_joined(&s) && tablet.core.is_joined(&s));
    }

    /// It never stands for anything but an application's space, whatever
    /// wrote it.
    #[test]
    fn a_deletion_of_anything_else_stands_for_nothing() {
        let ([mut phone, _, bo], _, rel) = with_a_list();
        let bo_shown = [(bo.id(), "Bo".to_owned())];
        let g = phone.core.create_group("Choir", "Ana", &bo_shown).unwrap();
        let own = [
            phone.core.account_id().unwrap(),
            phone.core.files_id().unwrap(),
            rel,
            g,
        ];
        for id in own
            .iter()
            .chain(&phone.core.journal_id())
            .copied()
            .collect::<Vec<_>>()
        {
            phone.in_account(vec![account::create_deletion(&[id], &[])]);
            assert!(!phone.core.is_deleted(&id) && !phone.core.refuses(&id));
        }
        assert!(phone.core.is_joined(&g));
        // nor on a device that does not hold it yet, where the account says
        // what it is; one that holds it takes the deletion back
        let laptop = phone.second_device();
        assert!(!laptop.core.spaces.contains_key(&rel));
        assert!(!laptop.core.refuses(&rel));
    }

    /// What a lost phone deleted: where nothing was built on it, it does not
    /// stand; where the laptop had, it does, and its days count for nothing
    /// until the person has looked.
    #[test]
    fn what_a_lost_phone_deleted_waits_for_the_review() {
        for built_on in [false, true] {
            let ([mut phone, mut laptop, _], ..) = with_a_list();
            let list = laptop.starts_list("The laptop's");
            phone.hears_account(&laptop);
            phone.hears_of(&laptop, &list);
            phone.deletes(&list);
            laptop.hears_account(&phone);
            assert!(laptop.core.is_deleted(&list) && !laptop.core.deletions_wait());
            if built_on {
                laptop.in_account(vec![account::create_space(&[5; 32], "x")]);
                // and the phone goes on
                phone.hears_account(&laptop);
                phone.in_account(vec![account::create_space(&[6; 32], "y")]);
                laptop.hears_account(&phone);
            }
            loses(&mut laptop, &phone.core.keys.key());
            assert_eq!(laptop.core.is_deleted(&list), built_on);
            assert_eq!(laptop.core.is_joined(&list), !built_on);
            assert!(laptop.core.deletions_wait());
            let account = laptop.core.account_id().unwrap();
            laptop.core.review_keep(&account, &[]).unwrap();
            assert!(!laptop.core.deletions_wait());
            assert!(laptop.core.is_deleted(&list), "she kept it all");
        }
    }

    /// "Erase now" is a root's word over that one deletion: none by another
    /// key, by a root of someone else, or over another deletion.
    #[test]
    fn only_the_recovery_words_erase_now() {
        let ([mut phone, _, bo], list, _) = with_a_list();
        let other = phone.starts_list("Other");
        phone.deletes(&list);
        phone.deletes(&other);
        let of = |p: &Person, s: &SpaceId| p.core.standing_deletions(s).remove(0);
        let (node, wrong) = (of(&phone, &list).node, of(&phone, &other).node);
        let me = phone.id();
        let sign = |root: &cardinal_crypto::RootKey, node| {
            let msg = account::erase_now_message(&me, node);
            root.sign(account::ERASE_CONTEXT, &msg).unwrap()
        };
        let (mine, theirs) = (phone.root.clone(), bo.root.clone());
        let tried = [
            (mine.fingerprint(), vec![0; 64]),
            (mine.fingerprint(), sign(&mine, &wrong)),
            (mine.fingerprint(), sign(&theirs, &node)),
            (theirs.fingerprint(), sign(&theirs, &node)),
        ];
        for (key, signature) in tried {
            phone.in_account(vec![account::set_erase_now(node, key, signature)]);
            assert!(!phone.core.erase_now(&of(&phone, &list)));
        }
        let right = account::set_erase_now(node, mine.fingerprint(), sign(&mine, &node));
        phone.in_account(vec![right]);
        assert!(phone.core.erase_now(&of(&phone, &list)));
        assert!(!phone.core.erase_now(&of(&phone, &other)));
        // a removed device's key means nothing here either way: another
        // device checks it alike
        let laptop = phone.second_device();
        assert!(laptop.core.erase_now(&of(&phone, &list)));
    }

    /// What a review says a lost device did, by the names of things.
    mod review_lines;
}
