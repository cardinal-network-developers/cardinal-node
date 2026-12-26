//! Identity logs: storage, evaluation, and the operations a device needs
//! (`identity.md`).
//!
//! Evaluation converts the entries to the model's abstract entries
//! ([`crate::model`]) and executes the normative `identity` program. The
//! checks the program leaves to the input facts are made here: proofs of
//! possession, the shape of `add_key`, and guardians revealed by their
//! commitments.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::sync::Mutex;

use cardinal_crypto::suite::{Algorithm, IdentitySigner};
use cardinal_crypto::{
    keyed_hash_parts, open, seal, DeviceKey, HybridKeyPair, HybridPublicKey, RecoveryPhrase,
    Sealed, SigningKey,
};
use zeroize::Zeroizing;

use crate::dag::{Dag, Inserted};
use crate::datalog::Val;
use crate::entry::{
    add_key_proof, check_add_key_proof, EntryBuilder, EntryId, IdentityEntry, IdentityOp, KeyId,
    OpBody, Power, Protocol, Wrap,
};
use crate::model::{self, hex_decode, hex_encode, Op, World};
use crate::Error;

/// Context prefix of a wrap of the identity encryption key.
pub const WRAP_CONTEXT: &[u8] = b"identity key";
/// Context prefix of a recovery wrap.
pub const RECOVERY_WRAP_CONTEXT: &[u8] = b"recovery wrap";
/// Context prefix of a key chain record.
pub const KEY_CHAIN_CONTEXT: &[u8] = b"key chain";
/// The prefix of a guardian commitment.
pub const GUARDIAN_COMMITMENT: &[u8] = b"cardinal guardian";

fn context(prefix: &[u8], binding: &[u8; 32]) -> Vec<u8> {
    [prefix, binding].concat()
}

/// A device's own keys: its signing key, its space key of space suite 1,
/// and its link key pair.
pub struct DeviceKeys {
    /// The ML-DSA-44 device key (D183).
    pub signing: DeviceKey,
    /// The Ed25519 space key it lists for space suite 1, and signs every
    /// entry of a space of that suite with (D187, `suites/space-1.md`).
    pub space: SigningKey,
    /// The hybrid link key pair.
    pub link: HybridKeyPair,
}

impl DeviceKeys {
    /// Fresh keys.
    pub fn generate() -> DeviceKeys {
        DeviceKeys {
            signing: DeviceKey::generate(),
            space: SigningKey::generate(),
            link: HybridKeyPair::generate(),
        }
    }

    /// The device key's fingerprint, which names it.
    pub fn key(&self) -> KeyId {
        self.signing.fingerprint()
    }

    /// Its space key of space suite 1.
    pub fn space_key(&self) -> [u8; 32] {
        self.space.public_key()
    }

    /// What this device sends to an admin to be added to `identity` at
    /// `power`: its whole public key, its link key and its proof of
    /// possession.
    pub fn request(&self, identity: &EntryId, power: Power) -> Result<KeyRequest, Error> {
        Ok(KeyRequest {
            key: self.key(),
            public: self.signing.public_key().to_vec(),
            power,
            link_key: self.link.public_key().clone(),
            proof: add_key_proof(&self.signing, identity, power, Some(self.link.public_key()))?,
        })
    }

    /// The `add_space_key` of this device's space key of space suite 1,
    /// for its own device key: written alone in an entry it signs itself,
    /// once it holds its log (D136, D187).
    pub fn space_key_op(&self) -> IdentityOp {
        IdentityOp::add_space_key(
            self.key(),
            crate::suites::space_suite_1(),
            &self.space_key(),
        )
    }

    /// Its space key of `suite`, whole, for a suite this software
    /// implements that signs with one: suite 1's Ed25519 key, and suite 2's
    /// ML-DSA-44 key ([`crate::suites::space_2_key_of`]).
    pub fn space_key_in(&self, suite: &[u8; 32]) -> Option<Vec<u8>> {
        if *suite == crate::suites::space_suite_1() {
            Some(self.space_key().to_vec())
        } else if *suite == crate::suites::space_suite_2() && crate::suites::reads_space_suite_2() {
            Some(
                crate::suites::space_2_key_of(&self.space)
                    .public_key()
                    .to_vec(),
            )
        } else {
            None
        }
    }

    /// The `add_space_key` of its space key of `suite`, for its own device
    /// key, where it has one (D187).
    pub fn space_key_op_in(&self, suite: &[u8; 32]) -> Option<IdentityOp> {
        let public = self.space_key_in(suite)?;
        Some(IdentityOp::add_space_key(self.key(), *suite, &public))
    }
}

/// A request to add a device or admin key, carrying its proof of
/// possession.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyRequest {
    /// The key's fingerprint.
    pub key: KeyId,
    /// The whole key, ML-DSA-44.
    pub public: Vec<u8>,
    /// The power asked for.
    pub power: Power,
    /// The link key.
    pub link_key: HybridPublicKey,
    /// The proof of possession, bound to the identity id.
    pub proof: Vec<u8>,
}

/// A key in effect.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyInfo {
    /// The signing key.
    pub key: KeyId,
    /// Its power.
    pub power: Power,
    /// Its link key (device and admin keys).
    pub link_key: Option<HybridPublicKey>,
    /// Its recovery public key (roots).
    pub recovery_key: Option<HybridPublicKey>,
    /// The entry that added it, or the recovery that kept it.
    pub added_in: EntryId,
}

/// The current identity encryption key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptionKeyInfo {
    /// The entry whose `set_encryption_key` set it.
    pub entry: EntryId,
    /// The public key.
    pub public: HybridPublicKey,
}

/// A space key an `add_space_key` of a valid entry lists, and its suite
/// does not refuse (D136, `identity.md#space-keys`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpaceKeyInfo {
    /// The entry that lists it.
    pub entry: EntryId,
    /// The device or admin key it is for.
    pub key: KeyId,
    /// The space suite, by its name.
    pub suite: [u8; 32],
    /// The key, as its suite writes it.
    pub public: Vec<u8>,
}

/// What an identity log means: the result of evaluating it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityState {
    /// The identity id.
    pub identity: EntryId,
    /// Whether the identity is frozen.
    pub frozen: bool,
    /// Whether more than one root is in effect.
    pub contested: bool,
    /// The heads of the log past its cut (`identity.md#contested-identities`,
    /// D146): those with an entry that makes the identity contested or
    /// frozen in their causal past. Empty unless it is one or the other.
    /// A space entry citing one of them does not count.
    pub past_cut: HashSet<EntryId>,
    /// Valid entries.
    pub valid: HashSet<EntryId>,
    /// Device and admin keys in effect.
    pub keys: BTreeMap<KeyId, KeyInfo>,
    /// Roots in effect.
    pub roots: BTreeMap<KeyId, KeyInfo>,
    /// The current encryption key.
    pub encryption_key: Option<EncryptionKeyInfo>,
    /// The fingerprint of every other encryption key a `set_encryption_key`
    /// here set, whether it counts or not: earlier ones, and what a device
    /// since removed set alone. An epoch wrapped for one is read by whoever
    /// has a lost device (`spaces.md#a-key-its-writer-had-not-heard-was-replaced`).
    pub other_encryption_keys: Vec<[u8; 32]>,
    /// Recovery policies in effect and not replaced.
    pub current_policies: Vec<EntryId>,
    /// Guardian decisions in effect: policies and recoveries. They are
    /// judged only as decisions, so they are not in `valid`.
    pub in_effect: HashSet<EntryId>,
    /// A base this software does not know, which the log's genesis or a
    /// valid `set_protocol` names (`evolution.md#a-base-a-device-does-not-know`).
    /// Then nothing of the log is relied on: no entry is valid, and no key,
    /// root or encryption key is in effect, until the software is updated.
    pub unknown_base: Option<[u8; 32]>,
    /// Whether two `set_protocol`s, neither in the other's causal past,
    /// name different bases and none whose causal past holds both settles
    /// them (D152, `evolution.md#declaring-what-you-speak`): the base is
    /// unknown, and the whole log is held as for `unknown_base`.
    pub base_undecided: bool,
    /// An algorithm this software does not have, which an `add_key` in the
    /// log names, where a key of it could change the result (D211): the
    /// whole log is held as for `unknown_base`. Where it could not, such a
    /// key signs nothing, and the log is judged as usual.
    pub unknown_algorithm: Option<[u8; 32]>,
    /// Every space key listed, in log order: kept, whether or not it is in
    /// effect anywhere. This software reads no suite that uses one, so
    /// none is used.
    pub space_keys: Vec<SpaceKeyInfo>,
    /// Every space key any entry of the log held lists, valid or not, less
    /// those their suite refuses: what a space entry's signature is
    /// checked against before it is stored (`spaces.md#authors`, D207).
    /// One listed by an entry that is not valid stands for no key, but
    /// what it signed is still that author's, stored and judged.
    pub space_keys_held: Vec<([u8; 32], Vec<u8>)>,
    /// The space key of each key, suite and head where it has one.
    space_at: HashMap<(KeyId, [u8; 32], EntryId), Vec<u8>>,
    /// The other way: the key a space key of a suite is listed for at a
    /// head, where it is that key's space key there.
    space_owner_at: HashMap<(Vec<u8>, [u8; 32], EntryId), KeyId>,
    effective_at: HashSet<(KeyId, EntryId)>,
    removed: HashSet<KeyId>,
    removed_at: HashSet<(KeyId, EntryId)>,
    removal: HashSet<(KeyId, EntryId)>,
}

impl IdentityState {
    /// The state of a log this software cannot check, which names a base
    /// it does not know, or whose base is undecided (D152): the identity,
    /// and nothing else (`evolution.md#a-base-a-device-does-not-know`).
    fn unchecked(identity: EntryId, held: HeldBase) -> IdentityState {
        IdentityState {
            identity,
            frozen: false,
            contested: false,
            past_cut: HashSet::new(),
            valid: HashSet::new(),
            keys: BTreeMap::new(),
            roots: BTreeMap::new(),
            encryption_key: None,
            other_encryption_keys: Vec::new(),
            current_policies: Vec::new(),
            in_effect: HashSet::new(),
            unknown_base: match held {
                HeldBase::Unknown(base) => Some(base),
                _ => None,
            },
            unknown_algorithm: match held {
                HeldBase::Algorithm(a) => Some(a),
                _ => None,
            },
            base_undecided: held == HeldBase::Undecided,
            space_keys: Vec::new(),
            space_keys_held: Vec::new(),
            space_at: HashMap::new(),
            space_owner_at: HashMap::new(),
            effective_at: HashSet::new(),
            removed: HashSet::new(),
            removed_at: HashSet::new(),
            removal: HashSet::new(),
        }
    }

    /// Whether the whole log is held unjudged, relied on in nothing: it
    /// names a base this software does not know, or its base is undecided
    /// (`evolution.md#a-base-a-device-does-not-know`, D152).
    pub fn held_unjudged(&self) -> bool {
        self.unknown_base.is_some() || self.base_undecided || self.unknown_algorithm.is_some()
    }

    /// Whether entry `e` is valid.
    pub fn is_valid(&self, e: &EntryId) -> bool {
        self.valid.contains(e)
    }

    /// Whether the identity is ambiguous: contested or frozen
    /// (`identity.md#contested-identities`).
    pub fn is_ambiguous(&self) -> bool {
        self.contested || self.frozen
    }

    /// Whether `head` is past the identity's cut (D146): a space entry
    /// citing it is held, not applied, while the identity is ambiguous.
    pub fn is_past_cut(&self, head: &EntryId) -> bool {
        self.past_cut.contains(head)
    }

    /// Whether a space entry signed by `key`, citing `head`, has a
    /// signature that counts before witnessing (`attrib` in the `space`
    /// program): `key` was a device or admin key in effect at `head`, and
    /// `head` is before the cut.
    pub fn signs_at(&self, key: &KeyId, head: &EntryId) -> bool {
        self.is_effective_at(key, head) && !self.is_past_cut(head)
    }

    /// The power of a device, admin, or root key in effect.
    pub fn power(&self, key: &KeyId) -> Option<Power> {
        self.keys
            .get(key)
            .or_else(|| self.roots.get(key))
            .map(|k| k.power)
    }

    /// Whether device or admin key `key` was in effect at `head` (the
    /// `effective_at` of the rules).
    pub fn is_effective_at(&self, key: &KeyId, head: &EntryId) -> bool {
        self.effective_at.contains(&(*key, *head))
    }

    /// The space key of `suite` that the device or admin key `key` has at
    /// `head` (`identity.md#space-keys`): listed by a valid entry that is
    /// `head` or in its past, `key` in effect at `head`, and no different
    /// one listed for `key` and `suite` there.
    pub fn space_key_at(&self, key: &KeyId, suite: &[u8; 32], head: &EntryId) -> Option<&[u8]> {
        self.space_at.get(&(*key, *suite, *head)).map(Vec::as_slice)
    }

    /// The device or admin key whose space key of `suite` at `head` is
    /// named `space_key` (its bytes in suite 1, its fingerprint in suite 2,
    /// [`crate::suites::space_key_name`]): the key a space entry signed by
    /// it stands for (`spaces.md#authors`). `None` where no key in effect
    /// at `head` has it as its space key there.
    pub fn space_key_owner_at(
        &self,
        space_key: &[u8],
        suite: &[u8; 32],
        head: &EntryId,
    ) -> Option<KeyId> {
        self.space_owner_at
            .get(&(space_key.to_vec(), *suite, *head))
            .copied()
    }

    /// The space key of `suite` the device or admin key `key` has where
    /// the log stands now: the one its valid listings give, where they give
    /// one (`identity.md#space-keys`), and the key is in effect.
    pub fn space_key_of(&self, key: &KeyId, suite: &[u8; 32]) -> Option<Vec<u8>> {
        if !self.keys.contains_key(key) {
            return None;
        }
        let mut listed = self
            .space_keys
            .iter()
            .filter(|k| k.key == *key && k.suite == *suite)
            .map(|k| &k.public);
        let first = listed.next()?;
        listed.all(|o| o == first).then(|| first.clone())
    }

    /// The device or admin key that a valid entry lists `space_key` of
    /// `suite` for, first in log order: what a `keep` naming the space key
    /// stands for (`spaces.md#authors`).
    pub fn space_key_owner(&self, space_key: &[u8], suite: &[u8; 32]) -> Option<KeyId> {
        self.space_keys
            .iter()
            .find(|k| {
                k.suite == *suite && crate::suites::space_key_name(suite, &k.public) == space_key
            })
            .map(|k| k.key)
    }

    /// The whole space key of `suite` that a valid entry lists under the
    /// name `name` ([`crate::suites::space_key_name`]): what a signature
    /// record naming it is checked against.
    pub fn space_key_named(&self, name: &[u8], suite: &[u8; 32]) -> Option<&[u8]> {
        self.space_keys
            .iter()
            .find(|k| k.suite == *suite && crate::suites::space_key_name(suite, &k.public) == name)
            .map(|k| k.public.as_slice())
    }

    /// The whole space key of `suite` that any entry of the log held lists
    /// under the name `name`, valid or not: what a space entry's signature
    /// is checked against before it is stored (D207).
    pub fn space_key_held(&self, name: &[u8], suite: &[u8; 32]) -> Option<&[u8]> {
        self.space_keys_held
            .iter()
            .find(|(q, k)| q == suite && crate::suites::space_key_name(suite, k) == name)
            .map(|(_, k)| k.as_slice())
    }

    /// Whether `key` was ever removed.
    pub fn is_removed(&self, key: &KeyId) -> bool {
        self.removed.contains(key)
    }

    /// Whether a removal of `key` is `head` or in its causal past.
    pub fn is_removed_at(&self, key: &KeyId, head: &EntryId) -> bool {
        self.removed_at.contains(&(*key, *head))
    }

    /// Pairs `(key, head)` for which `key` was in effect at `head`.
    pub fn effective_at(&self) -> impl Iterator<Item = &(KeyId, EntryId)> {
        self.effective_at.iter()
    }

    /// Removed keys.
    pub fn removed(&self) -> impl Iterator<Item = &KeyId> {
        self.removed.iter()
    }

    /// Pairs `(key, head)` for which a removal of `key` is in `head`'s past.
    pub fn removed_at(&self) -> impl Iterator<Item = &(KeyId, EntryId)> {
        self.removed_at.iter()
    }

    /// The entries that removed `key`: a `remove_key` in effect, or a
    /// `recover` applied that keeps it not.
    pub fn removals_of(&self, key: &KeyId) -> Vec<EntryId> {
        let mut v: Vec<EntryId> = self
            .removal
            .iter()
            .filter(|(k, _)| k == key)
            .map(|(_, e)| *e)
            .collect();
        v.sort();
        v
    }
}

/// An identity log: the entries of one identity.
pub struct IdentityLog {
    id: EntryId,
    root0: KeyId,
    dag: Dag<IdentityEntry>,
    state: Mutex<Option<Arc<IdentityState>>>,
    /// Other identities' logs held under this one's label: guardians'
    /// entries, up to their `endorse` and `confirm`, which guardian
    /// software delivers to the guarded identity
    /// (`identity.md#distribution`). Evaluating this log reads them.
    attached: BTreeMap<EntryId, IdentityLog>,
    /// Other identities' entries not (yet) part of a guardian's act on
    /// this log: held until an act makes them its past, at most
    /// [`MAX_PENDING`], the oldest dropped first. Never evaluated or
    /// served.
    unattached: std::collections::VecDeque<IdentityEntry>,
    unattached_ids: HashSet<EntryId>,
    /// Entries of other identities newly kept, until taken
    /// ([`take_attached`](IdentityLog::take_attached)).
    promoted: Vec<EntryId>,
    /// What decides, as an entry arrives, whether it can ever count
    /// ([`Gate`]).
    gate: Gate,
    /// The entries held for their parents, oldest first, and the size of
    /// each still held: at most [`MAX_WAITING_BYTES`] of them.
    waiting: Waiting,
}

/// The most bytes of entries one log holds for parents that have not come,
/// the oldest let go first. Nobody can make a device keep more of what it
/// cannot place than this; a log's own entries, fetched out of order,
/// rarely come near it, and what is let go is fetched again once its
/// parents are here.
pub const MAX_WAITING_BYTES: usize = 8 << 20;

#[derive(Default)]
struct Waiting {
    order: std::collections::VecDeque<EntryId>,
    sizes: HashMap<EntryId, usize>,
    bytes: usize,
}

impl Waiting {
    fn hold(&mut self, id: EntryId, size: usize) {
        self.order.push_back(id);
        self.sizes.insert(id, size);
        self.bytes += size;
    }

    fn placed(&mut self, id: &EntryId) {
        if let Some(n) = self.sizes.remove(id) {
            self.bytes -= n;
        }
    }

    /// The oldest held while there are too many bytes of them.
    fn over(&mut self, most: usize) -> Vec<EntryId> {
        let mut out = Vec::new();
        while self.bytes > most {
            let Some(id) = self.order.pop_front() else {
                break;
            };
            if let Some(n) = self.sizes.remove(&id) {
                self.bytes -= n;
                out.push(id);
            }
        }
        if self.order.len() > 2 * self.sizes.len() + 64 {
            let sizes = &self.sizes;
            self.order.retain(|id| sizes.contains_key(id));
        }
        out
    }
}

/// Whether an entry that arrives can ever count, settled when its parents
/// are all present and before it is kept, passed on or built on
/// (`identity.md#refused-on-arrival`, D149). Only what is invalid whatever
/// else arrives is refused:
///
/// - an entry with a `recover` that its own new root did not sign. Such an
///   entry is a decision whose signer is not the one it names, or a
///   decision that is not alone in its entry, or an entry that is a
///   decision while it is no root's, admin's or device's to write
///   (`identity.md#guardian-decisions`); every reading fails it. Kept, its
///   `recover` would name a power for a key it does not hold
///   (`power0`, `ambiguous` in `model/rules.md`);
/// - an entry signed by a key that nothing in its causal past names: as
///   added, as the root or a kept key of a recovery, or as a policy's
///   controller, unless it is a lone `recover` naming its signer, which is
///   how a recovery's new root first appears. A key that nothing in an
///   entry's past names has no power there, and its past is all present.
///
/// Both depend only on the entry and its causal past, so what is refused
/// is refused on every device, whatever order things came in (D149): a key
/// named only in a branch concurrent with the entry lets nothing through.
/// A log held unjudged (D118), or one that names a base this software does
/// not know, is not judged at all, here included.
#[derive(Default)]
struct Gate {
    /// For each key named, the placed entries that name it.
    named: HashMap<KeyId, Vec<EntryId>>,
    /// Each key named whole, by its fingerprint: its algorithm id and the
    /// key (`identity.md#keys-named-by-fingerprint`).
    whole: HashMap<KeyId, ([u8; 32], Vec<u8>)>,
    open: bool,
}

impl Gate {
    /// Why `e`, whose parents are `parents`, all present in `dag`, can
    /// never count, if it cannot.
    fn refuses(
        &self,
        dag: &Dag<IdentityEntry>,
        parents: &[EntryId],
        e: &IdentityEntry,
    ) -> Option<&'static str> {
        if self.open || e.is_genesis() || e.is_unjudged() {
            return None;
        }
        let signer = e.signer();
        let mut lone_recovery = e.ops().len() == 1;
        for op in e.ops() {
            if let OpBody::Recover { root, .. } = op.body() {
                if *root != signer {
                    return Some("a recovery its new root did not sign");
                }
            } else {
                lone_recovery = false;
            }
        }
        if lone_recovery {
            // its key is in the entry itself
            let (_, alg, public) = e.keys_named().next().expect("a recover");
            return Self::verifies(e, &alg, public);
        }
        // named by a parent or an ancestor of one
        let in_past = |n: &EntryId| parents.iter().any(|p| dag.is_ancestor_or_self(n, p));
        if self
            .named
            .get(&signer)
            .is_some_and(|by| by.iter().any(in_past))
        {
            let Some((alg, public)) = self.whole.get(&signer) else {
                return Some("signed by a key nothing in its past names whole");
            };
            return Self::verifies(e, alg, public);
        }
        Some("signed by a key nothing in its past names")
    }

    /// The entry's signature, checked against the whole key its record
    /// names by fingerprint: an object whose signature does not verify is
    /// not that object (`encoding.md#signed-objects`). A key of an
    /// algorithm this software does not have is not checked: such a key
    /// signs nothing here, and where it could matter the log is held
    /// unjudged (D211). Software that gains the algorithm reads the log
    /// again from its bytes and checks these then, dropping what fails.
    fn verifies(e: &IdentityEntry, alg: &[u8; 32], public: &[u8]) -> Option<&'static str> {
        match Algorithm::from_id(alg) {
            None => None,
            Some(a) if e.verifies_by(a, public) => None,
            Some(_) => Some("a signature that does not verify"),
        }
    }

    /// Notes the keys a placed entry names.
    fn note(&mut self, e: &IdentityEntry) {
        if e.is_unjudged() {
            self.open = true;
        }
        let id = e.id();
        let mut name = |k: &KeyId| {
            let by = self.named.entry(*k).or_default();
            if by.last() != Some(&id) {
                by.push(id);
            }
        };
        for (k, alg, public) in e.keys_named() {
            self.whole
                .entry(k)
                .or_insert_with(|| (alg, public.to_vec()));
        }
        for op in e.ops() {
            match op.body() {
                OpBody::AddKey { key, .. } => name(key),
                OpBody::Recover { root, keep, .. } => {
                    name(root);
                    keep.iter().for_each(&mut name);
                }
                OpBody::SetRecovery {
                    controller: Some(c),
                    ..
                } => name(c),
                OpBody::SetProtocol { protocol } if !protocol.is_known() => self.open = true,
                _ => {}
            }
        }
    }
}

/// The most entries of other identities held while nothing shows them to
/// be a guardian's act on a log.
pub const MAX_PENDING: usize = 512;

/// The result of creating an identity.
pub struct Created {
    /// The new log, holding its genesis entry.
    pub log: IdentityLog,
    /// The recovery phrase, to show the person once.
    pub phrase: RecoveryPhrase,
    /// The identity encryption key pair.
    pub encryption: HybridKeyPair,
}

fn check_genesis(g: &IdentityEntry) -> Result<KeyId, Error> {
    if !g.is_genesis() {
        return Err(Error::BadGenesis("not a genesis entry"));
    }
    let roots: Vec<&OpBody> = g
        .ops()
        .iter()
        .map(|o| o.body())
        .filter(|b| matches!(b, OpBody::AddKey { power: 3, .. }))
        .collect();
    let [OpBody::AddKey {
        key,
        public,
        recovery_key,
        ..
    }] = roots[..]
    else {
        return Err(Error::BadGenesis("exactly one root key"));
    };
    if *key != g.signer() {
        return Err(Error::BadGenesis("signed by its root key"));
    }
    if !g.verifies_by(Algorithm::Root1, public) {
        return Err(Error::BadSignature);
    }
    if recovery_key.is_none() {
        return Err(Error::BadGenesis("the root names its recovery key"));
    }
    // exactly one, which names no policy it changes and no controller: its
    // root is that (`identity.md#operations`)
    let policies = g.ops().iter().map(|o| o.body());
    let policies: Vec<&OpBody> = policies
        .filter(|b| matches!(b, OpBody::SetRecovery { .. }))
        .collect();
    let [OpBody::SetRecovery {
        changes: None,
        controller: None,
        ..
    }] = policies[..]
    else {
        return Err(Error::BadGenesis("set_recovery"));
    };
    Ok(*key)
}

impl IdentityLog {
    /// A log holding only its genesis entry, which is checked. A genesis
    /// held unjudged, one naming a base this software does not know, is not:
    /// the log is held, and nothing of it is relied on (D118).
    pub fn from_genesis(genesis: IdentityEntry) -> Result<IdentityLog, Error> {
        if !genesis.is_genesis() {
            return Err(Error::BadGenesis("not a genesis entry"));
        }
        let root0 = if genesis.is_unjudged() {
            [0; 32]
        } else {
            check_genesis(&genesis)?
        };
        let id = genesis.id();
        let mut gate = Gate::default();
        gate.note(&genesis);
        let mut dag = Dag::new();
        dag.insert(id, Vec::new(), genesis);
        Ok(IdentityLog {
            id,
            root0,
            dag,
            state: Mutex::new(None),
            attached: BTreeMap::new(),
            unattached: std::collections::VecDeque::new(),
            unattached_ids: HashSet::new(),
            promoted: Vec::new(),
            gate,
            waiting: Waiting::default(),
        })
    }

    /// Creates an identity with a fresh recovery phrase, `device` as its
    /// first admin, a fresh encryption key, a policy naming no guardians,
    /// and the draft protocol; and, in a second entry, `device`'s space key
    /// of space suite 1.
    pub fn create(device: &DeviceKeys) -> Result<Created, Error> {
        Self::create_with(
            RecoveryPhrase::generate(),
            device,
            HybridKeyPair::generate(),
        )
    }

    /// [`create`](Self::create) with a given phrase and encryption key.
    /// Its genesis names the draft base: every genesis names its base, and
    /// one with no protocol record is malformed.
    pub fn create_with(
        phrase: RecoveryPhrase,
        device: &DeviceKeys,
        encryption: HybridKeyPair,
    ) -> Result<Created, Error> {
        Self::create_speaking(phrase, device, encryption, Protocol::draft())
    }

    /// [`create_with`](Self::create_with), with the genesis's protocol
    /// record.
    pub fn create_speaking(
        phrase: RecoveryPhrase,
        device: &DeviceKeys,
        encryption: HybridKeyPair,
        protocol: Protocol,
    ) -> Result<Created, Error> {
        let root = phrase.root_signing_key();
        let root_key = root.fingerprint();
        let recovery = phrase.recovery_key_pair();
        let admin_proof = add_key_proof(
            &device.signing,
            &root_key,
            Power::Admin,
            Some(device.link.public_key()),
        )?;
        // In genesis the identity id does not exist yet, so the root key
        // stands in for it as the binding of wraps (DEVIATIONS.md).
        let binding = root_key;
        let wrap = make_wrap(
            &encryption,
            &device.key(),
            device.link.public_key(),
            &binding,
        );
        let rwrap = seal(
            recovery.public_key(),
            &encryption.secret_bytes()[..],
            &context(RECOVERY_WRAP_CONTEXT, &binding),
        );
        let genesis = EntryBuilder::genesis(protocol)
            .op(IdentityOp::add_key(
                root.public_key(),
                Algorithm::Root1,
                Power::Root,
                None,
                None,
                Some(recovery.public_key()),
            ))
            .op(IdentityOp::add_key(
                device.signing.public_key(),
                Algorithm::MlDsa44,
                Power::Admin,
                Some(device.link.public_key()),
                Some(admin_proof),
                None,
            ))
            .op(IdentityOp::set_recovery_unguarded(None, None))
            .op(IdentityOp::set_encryption_key(
                encryption.public_key(),
                &[wrap],
                &[rwrap],
                &[],
            ))
            .sign(&root)?;
        let mut log = IdentityLog::from_genesis(genesis)?;
        // the first device lists its space key of every suite it
        // implements, each alone in an entry of its own, at once (D187,
        // `identity.md#space-keys`)
        for suite in crate::suites::space_suites() {
            log.list_space_key_in(device, &suite)?;
        }
        Ok(Created {
            log,
            phrase,
            encryption,
        })
    }

    /// The whole key a fingerprint names in this log, with its algorithm:
    /// from the `add_key` that added it, or the `recover` that named it
    /// (`identity.md#keys-named-by-fingerprint`). `None` for a key no
    /// entry here names, or one of an algorithm this software lacks.
    pub fn whole_key(&self, key: &KeyId) -> Option<(Algorithm, Vec<u8>)> {
        let (alg, public) = self.gate.whole.get(key)?;
        Some((Algorithm::from_id(alg)?, public.clone()))
    }

    /// The identity id.
    pub fn id(&self) -> EntryId {
        self.id
    }

    /// The genesis root key.
    pub fn genesis_root(&self) -> KeyId {
        self.root0
    }

    /// The entries' graph.
    pub fn dag(&self) -> &Dag<IdentityEntry> {
        &self.dag
    }

    /// An entry.
    pub fn get(&self, id: &EntryId) -> Option<&IdentityEntry> {
        self.dag.get(id)
    }

    /// The current heads.
    pub fn heads(&self) -> Vec<EntryId> {
        self.dag.heads()
    }

    /// Whether entries are waiting for parents, here or in a log held
    /// under this one's label.
    pub fn is_waiting(&self) -> bool {
        // and an act on this log whose past is not all here
        self.dag.held().next().is_some()
            || self
                .unattached
                .iter()
                .any(|e| self.is_act_here(&e.identity(), e))
    }

    /// The heads of this log, then of each log held under its label: what
    /// a notice of the label names.
    pub fn all_heads(&self) -> Vec<EntryId> {
        let mut v = self.heads();
        for l in self.attached.values() {
            v.extend(l.heads());
        }
        v
    }

    /// The number of entries held (not counting those waiting for
    /// parents).
    pub fn len(&self) -> usize {
        self.dag.len()
    }

    /// Whether the log holds no entries (never true: it holds genesis).
    pub fn is_empty(&self) -> bool {
        self.dag.is_empty()
    }

    /// Entries in log order.
    pub fn entries(&self) -> impl Iterator<Item = &IdentityEntry> {
        self.dag.iter().map(|(_, e)| e)
    }

    /// Whether this log is held unjudged: its genesis names a base this
    /// software does not know (D118). Its entries are kept, and nothing of
    /// it is relied on.
    pub fn is_held(&self) -> bool {
        self.dag
            .get(&self.id)
            .is_some_and(IdentityEntry::is_unjudged)
    }

    /// The base a log held unjudged names, if it is one.
    fn held_base(&self) -> Option<[u8; 32]> {
        let g = self.dag.get(&self.id)?;
        g.is_unjudged()
            .then(|| g.protocol().map_or([0; 32], |p| p.base))
    }

    /// Decodes an entry for this log: as any entry is, or, where the log is
    /// held unjudged, as [`IdentityEntry::decode_unjudged`] reads one, by
    /// its frame alone, whatever suite its signatures are of.
    pub fn decode_entry(&self, bytes: &[u8]) -> Result<IdentityEntry, Error> {
        // Of a log held unjudged only the frame every base keeps is read
        // (D131): kind, field 1 and field 2, whatever else the entry holds.
        if self.is_held() {
            return IdentityEntry::decode_unjudged(bytes);
        }
        IdentityEntry::decode(bytes)
    }

    /// Adds an entry received from anyone. It is held until its parents
    /// arrive. An entry held unjudged goes only into a log held unjudged.
    pub fn insert(&mut self, entry: IdentityEntry) -> Result<Inserted, Error> {
        if entry.is_unjudged() && !entry.is_genesis() && !self.is_held() {
            return Err(Error::Malformed("a signature record of another suite"));
        }
        if entry.is_genesis() {
            return if entry.id() == self.id {
                Ok(Inserted::Duplicate)
            } else {
                Err(Error::WrongIdentity)
            };
        }
        if entry.identity() != self.id {
            return Err(Error::WrongIdentity);
        }
        // Judged before it is kept, once its past is all here ([`Gate`]).
        if entry.parents().iter().all(|p| self.dag.contains(p)) {
            if let Some(why) = self.gate.refuses(&self.dag, entry.parents(), &entry) {
                return Err(Error::NotAuthorized(why));
            }
        }
        let gate = &mut self.gate;
        let admit = |dag: &Dag<IdentityEntry>, parents: &[EntryId], e: &IdentityEntry| {
            let ok = gate.refuses(dag, parents, e).is_none();
            if ok {
                gate.note(e);
            }
            ok
        };
        let (id, size) = (entry.id(), entry.encode().len());
        let r = self
            .dag
            .insert_checked(id, entry.parents().to_vec(), entry, admit)
            .ok_or(Error::NotAuthorized("refused"))?;
        match &r {
            Inserted::Held(_) => {
                self.waiting.hold(id, size);
                for old in self.waiting.over(MAX_WAITING_BYTES) {
                    self.dag.drop_held(&old);
                }
            }
            Inserted::Added(placed) => {
                for p in placed {
                    self.waiting.placed(p);
                }
            }
            Inserted::Duplicate => {}
        }
        if matches!(r, Inserted::Added(_)) {
            *self.state.get_mut().expect("lock") = None;
            // a decision arriving after the acts on it
            if !self.unattached.is_empty() {
                let waiting: BTreeSet<EntryId> =
                    self.unattached.iter().map(|e| e.identity()).collect();
                for of in waiting {
                    self.promote(&of);
                }
            }
        }
        Ok(r)
    }

    /// The entries of other identities kept since this was last asked, in
    /// the order they were kept: what to store and serve under this log's
    /// label.
    pub fn take_attached(&mut self) -> Vec<IdentityEntry> {
        let ids = std::mem::take(&mut self.promoted);
        ids.iter()
            .filter_map(|id| self.attached.values().find_map(|l| l.get(id)).cloned())
            .collect()
    }

    /// Decodes and adds an entry.
    pub fn insert_bytes(&mut self, bytes: &[u8]) -> Result<Inserted, Error> {
        self.insert(self.decode_entry(bytes)?)
    }

    /// Adds an entry of this log, or of another identity's log held under
    /// this one's label ([`attach`](Self::attach)).
    pub fn insert_any(&mut self, entry: IdentityEntry) -> Result<Inserted, Error> {
        if entry.identity() == self.id {
            self.insert(entry)
        } else {
            self.attach(entry)
        }
    }

    /// Adds an entry of another identity's log, held under this one's
    /// label: a guardian's, delivered with its `endorse` or `confirm`.
    ///
    /// Only the causal past of an act of a guardian on this log is kept: an
    /// `endorse` or `confirm` naming a decision here, whose position and
    /// salt open a commitment of that decision's policy for the identity
    /// that wrote it. Anything else waits, bounded, for such an act, and is
    /// not evaluated or served. `Added` lists every entry newly kept.
    pub fn attach(&mut self, entry: IdentityEntry) -> Result<Inserted, Error> {
        // nothing of a log held unjudged acts on another's (D118)
        if entry.is_unjudged() {
            return Err(Error::Malformed("an entry held unjudged"));
        }
        let of = entry.identity();
        if of == self.id {
            return Err(Error::WrongIdentity);
        }
        let id = entry.id();
        if self.unattached_ids.contains(&id)
            || self
                .attached
                .get(&of)
                .is_some_and(|l| l.dag.contains(&id) || l.dag.is_held(&id))
        {
            return Ok(Inserted::Duplicate);
        }
        self.unattached_ids.insert(id);
        self.unattached.push_back(entry);
        while self.unattached.len() > MAX_PENDING {
            if let Some(old) = self.unattached.pop_front() {
                self.unattached_ids.remove(&old.id());
            }
        }
        let added = self.promote(&of);
        if added.is_empty() {
            return Ok(Inserted::Held(vec![id]));
        }
        *self.state.get_mut().expect("lock") = None;
        Ok(Inserted::Added(added))
    }

    /// Whether `e`, of identity `of`, is a guardian's act on this log.
    fn is_act_here(&self, of: &EntryId, e: &IdentityEntry) -> bool {
        e.ops().iter().any(|op| {
            let (d, pos, salt) = match op.body() {
                OpBody::Endorse {
                    decision,
                    position,
                    salt,
                }
                | OpBody::Confirm {
                    decision,
                    position,
                    salt,
                    ..
                } => (decision, *position, salt),
                _ => return false,
            };
            let Some(de) = self.dag.get(d) else {
                return false;
            };
            let policy = de.ops().iter().find_map(|o| match o.body() {
                OpBody::Recover { policy, .. } => Some(*policy),
                OpBody::SetRecovery {
                    changes: Some(p), ..
                } => Some(*p),
                _ => None,
            });
            let Some(commitments) = policy.and_then(|p| self.dag.get(&p)).and_then(|pe| {
                pe.ops().iter().find_map(|o| match o.body() {
                    OpBody::SetRecovery { commitments, .. } => Some(commitments.clone()),
                    _ => None,
                })
            }) else {
                return false;
            };
            pos >= 1
                && (pos as usize) <= commitments.len()
                && commitments[pos as usize - 1] == guardian_commitment(salt, of)
        })
    }

    /// Moves `of`'s waiting entries that are the past of an act on this
    /// log into its attached log. Returns the ids moved.
    fn promote(&mut self, of: &EntryId) -> Vec<EntryId> {
        let mine: Vec<IdentityEntry> = self
            .unattached
            .iter()
            .filter(|e| e.identity() == *of)
            .cloned()
            .collect();
        let genesis = self
            .attached
            .get(of)
            .and_then(|l| l.get(&l.id).cloned())
            .or_else(|| mine.iter().find(|e| e.is_genesis()).cloned());
        let Some(genesis) = genesis else {
            return Vec::new();
        };
        let Ok(mut all) = IdentityLog::from_genesis(genesis) else {
            return Vec::new();
        };
        if let Some(l) = self.attached.get(of) {
            for e in l.entries() {
                let _ = all.insert(e.clone());
            }
        }
        for e in &mine {
            if !e.is_genesis() {
                let _ = all.insert(e.clone());
            }
        }
        let acts: Vec<EntryId> = all
            .entries()
            .filter(|e| self.is_act_here(of, e))
            .map(|e| e.id())
            .collect();
        let mut keep: HashSet<EntryId> = all.dag.ancestors_of(&acts);
        keep.extend(acts.iter().copied());
        let have = |id: &EntryId| self.attached.get(of).is_some_and(|l| l.dag.contains(id));
        let new: Vec<EntryId> = all
            .dag
            .log_order()
            .iter()
            .filter(|id| keep.contains(*id) && !have(id))
            .copied()
            .collect();
        if new.is_empty() {
            return Vec::new();
        }
        let target = match self.attached.remove(of) {
            Some(l) => l,
            None => {
                let g = all.get(&all.id).expect("genesis").clone();
                IdentityLog::from_genesis(g).expect("checked")
            }
        };
        let mut target = target;
        for id in &new {
            let e = all.get(id).expect("held").clone();
            let _ = target.insert(e);
        }
        self.attached.insert(*of, target);
        let moved: HashSet<EntryId> = new.iter().copied().collect();
        self.unattached.retain(|e| !moved.contains(&e.id()));
        for id in &new {
            self.unattached_ids.remove(id);
        }
        self.promoted.extend(new.iter().copied());
        *self.state.get_mut().expect("lock") = None;
        new
    }

    /// The other identities' logs held under this one's label.
    pub fn attached(&self) -> impl Iterator<Item = &IdentityLog> {
        self.attached.values()
    }

    /// One of them.
    pub fn attached_log(&self, identity: &EntryId) -> Option<&IdentityLog> {
        self.attached.get(identity)
    }

    /// `ids` held here and everything in their causal past.
    fn past_of(&self, ids: impl IntoIterator<Item = EntryId>) -> HashSet<EntryId> {
        let mut past = HashSet::new();
        let mut stack: Vec<EntryId> = ids.into_iter().collect();
        while let Some(id) = stack.pop() {
            if self.dag.get(&id).is_none() || !past.insert(id) {
                continue;
            }
            stack.extend(self.dag.parents(&id).iter().copied());
        }
        past
    }

    /// What a device whose `key` this log removed is sent
    /// (`link.md#identity-binding`, D287, D296): the log as far as its
    /// removal, the entries that removed it and their causal past, and of
    /// the guardians' logs, among those attached here and `others`, only
    /// the confirmations of a decision in that past, each with its own
    /// causal past: a recovery is not judged without them. Never an entry
    /// written after the removal, never a whole guardian's log. The
    /// entries come in each log's order, this log's first; with them, the
    /// ids of the removals. Nothing where this log does not remove `key`.
    pub fn removal_past(
        &self,
        key: &KeyId,
        others: &[&IdentityLog],
    ) -> (Vec<IdentityEntry>, Vec<EntryId>) {
        // judged with the guardians' logs at hand, as their confirmations
        // decide a recovery
        let removals = match others {
            [] => self.state().removals_of(key),
            _ => self.evaluate(others).removals_of(key),
        };
        if removals.is_empty() {
            return (Vec::new(), removals);
        }
        let past = self.past_of(removals.iter().copied());
        (self.with_acts(&past, others, false), removals)
    }

    /// What alerts the person's devices to `decisions`, a `recover` or a
    /// `set_recovery` (`identity.md#how-guardians-act`, D292): each with
    /// its causal past here, and of the guardians' logs, among those
    /// attached here and `others`, each endorsement and confirmation of
    /// one, with its causal past. Signed, and nothing the person's devices
    /// could not judge for themselves.
    pub fn decision_evidence(
        &self,
        decisions: &[EntryId],
        others: &[&IdentityLog],
    ) -> Vec<IdentityEntry> {
        let past = self.past_of(decisions.iter().copied());
        self.with_acts(&past, others, true)
    }

    /// The entries of `past`, in this log's order, then of the guardians'
    /// logs, among those attached here and `others`, the confirmations of
    /// a decision in `past`, and its endorsements too where `endorsements`,
    /// each with its causal past in its own log.
    fn with_acts(
        &self,
        past: &HashSet<EntryId>,
        others: &[&IdentityLog],
        endorsements: bool,
    ) -> Vec<IdentityEntry> {
        let mut out: Vec<IdentityEntry> = self
            .entries()
            .filter(|e| past.contains(&e.id()))
            .cloned()
            .collect();
        let mut seen: HashSet<EntryId> = past.clone();
        let logs = self.attached().chain(others.iter().copied());
        for l in logs.filter(|l| l.id() != self.id()) {
            let acts = l.entries().filter(|e| {
                e.ops().iter().any(|o| match o.body() {
                    OpBody::Confirm { decision, .. } => past.contains(decision),
                    OpBody::Endorse { decision, .. } => endorsements && past.contains(decision),
                    _ => false,
                })
            });
            let theirs = l.past_of(acts.map(|e| e.id()));
            for e in l.entries().filter(|e| theirs.contains(&e.id())) {
                if seen.insert(e.id()) {
                    out.push(e.clone());
                }
            }
        }
        out
    }

    /// Whether an attached entry is held.
    pub fn has_attached(&self, id: &EntryId) -> bool {
        self.attached.values().any(|l| l.dag.contains(id))
    }

    /// The evaluated state of this log alone.
    pub fn state(&self) -> Arc<IdentityState> {
        let mut cache = self.state.lock().expect("state lock");
        if let Some(s) = cache.as_ref() {
            return s.clone();
        }
        let s = Arc::new(self.evaluate(&[]));
        *cache = Some(s.clone());
        s
    }

    /// Evaluates this log, with other identities' logs (guardians, and
    /// the logs those confirmations depend on) for confirmations.
    pub fn evaluate(&self, others: &[&IdentityLog]) -> IdentityState {
        // A log held unjudged is not evaluated: the base its genesis names
        // is not one this software knows (D118).
        if let Some(base) = self.held_base() {
            return IdentityState::unchecked(self.id, HeldBase::Unknown(base));
        }
        let mut logs: Vec<&IdentityLog> = vec![self];
        logs.extend(
            others
                .iter()
                .copied()
                .filter(|l| l.id != self.id && !l.is_held()),
        );
        let plan = gather(&logs);
        let owned = plan.owned();
        let refs = plan.refs(&owned);
        let conv = Conversion::new(&refs);
        conv.state(refs[0])
    }

    /// Appends an entry signed by `author`, with the current heads as
    /// parents.
    pub fn append(
        &mut self,
        author: &dyn IdentitySigner,
        ops: Vec<IdentityOp>,
    ) -> Result<IdentityEntry, Error> {
        let mut b = EntryBuilder::new(self.id, &self.parents_to_write());
        for op in ops {
            b = b.op(op);
        }
        let e = b.sign(author)?;
        self.insert(e.clone())?;
        Ok(e)
    }

    fn require(
        &self,
        author: &dyn IdentitySigner,
        min: Power,
    ) -> Result<Arc<IdentityState>, Error> {
        let st = self.state();
        match st.power(&author.fingerprint()) {
            Some(p) if p >= min => Ok(st),
            Some(_) => Err(Error::NotAuthorized("the key's power is too low")),
            None => Err(Error::NotAuthorized("the key is not in effect")),
        }
    }

    /// Adds a device or admin key. If `encryption` is the current
    /// encryption key pair, the same entry wraps it for the new key.
    pub fn add_key(
        &mut self,
        author: &dyn IdentitySigner,
        request: &KeyRequest,
        encryption: Option<&HybridKeyPair>,
    ) -> Result<IdentityEntry, Error> {
        let need = if request.power == Power::Device {
            Power::Admin
        } else {
            Power::Admin.max(request.power)
        };
        if request.power == Power::Root {
            return Err(Error::NotAuthorized("roots are added only by replacement"));
        }
        self.require(author, need)?;
        if Algorithm::MlDsa44.is_weak(&request.public)
            || Algorithm::MlDsa44.fingerprint(&request.public) != request.key
            || !check_add_key_proof(
                &self.id,
                Algorithm::MlDsa44,
                &request.public,
                request.power.value(),
                Some(&request.link_key),
                &request.proof,
            )
        {
            return Err(Error::Malformed("bad proof of possession"));
        }
        let mut ops = vec![IdentityOp::add_key(
            &request.public,
            Algorithm::MlDsa44,
            request.power,
            Some(&request.link_key),
            Some(request.proof.clone()),
            None,
        )];
        if let Some(enc) = encryption {
            ops.push(IdentityOp::wrap(&[make_wrap(
                enc,
                &request.key,
                &request.link_key,
                &self.id,
            )]));
        }
        self.append(author, ops)
    }

    /// Lists `device`'s space key of space suite 1 for its own device key,
    /// alone in an entry it signs itself (`identity.md#space-keys`, D187):
    /// what a device does once it holds its log.
    pub fn list_space_key(&mut self, device: &DeviceKeys) -> Result<IdentityEntry, Error> {
        self.append(&device.signing, vec![device.space_key_op()])
    }

    /// Lists `device`'s space key of `suite` for its own device key, alone
    /// in an entry it signs itself (D187): one entry for each suite.
    pub fn list_space_key_in(
        &mut self,
        device: &DeviceKeys,
        suite: &[u8; 32],
    ) -> Result<IdentityEntry, Error> {
        let op = device
            .space_key_op_in(suite)
            .ok_or(Error::NotAuthorized("a space suite this software lacks"))?;
        self.append(&device.signing, vec![op])
    }

    /// Removes a device or admin key. The author must have strictly more
    /// power. Afterwards an admin MUST set a fresh encryption key
    /// ([`set_encryption_key`](Self::set_encryption_key)).
    pub fn remove_key(
        &mut self,
        author: &dyn IdentitySigner,
        key: &KeyId,
    ) -> Result<IdentityEntry, Error> {
        self.check_removal(author, key)?;
        self.append(author, vec![IdentityOp::remove_key(*key)])
    }

    /// Removes a key that was lost or stolen. What the key wrote that no
    /// other key built on is left out of the removal's parents, which
    /// discards it; [`remove_key`](Self::remove_key) keeps it. A person
    /// choosing to keep some of it would name those entries as parents too.
    pub fn remove_lost_key(
        &mut self,
        author: &dyn IdentitySigner,
        key: &KeyId,
    ) -> Result<IdentityEntry, Error> {
        self.remove_lost_key_keeping(author, key, &[])
    }

    /// Whether `author` may remove `key` now, as [`remove_key`](Self::remove_key)
    /// and [`remove_lost_key`](Self::remove_lost_key) check it, writing nothing.
    pub fn check_removal(&self, author: &dyn IdentitySigner, key: &KeyId) -> Result<(), Error> {
        self.check_removal_by(&author.fingerprint(), key)
    }

    /// [`check_removal`](Self::check_removal), of the key `author` names
    /// by its fingerprint: what a removal it would sign is refused by,
    /// asked without the key itself, since nothing is signed.
    pub fn check_removal_by(&self, author: &KeyId, key: &KeyId) -> Result<(), Error> {
        let st = self.state();
        let target = st
            .power(key)
            .ok_or(Error::NotAuthorized("the key is not in effect"))?;
        let mine = st
            .power(author)
            .ok_or(Error::NotAuthorized("the author is not in effect"))?;
        if mine <= target || mine < Power::Admin {
            return Err(Error::NotAuthorized("removals go strictly down in power"));
        }
        Ok(())
    }

    /// The entries of `key` that a removal written now as a lost key's
    /// ([`remove_lost_key`](Self::remove_lost_key)) would leave out: those
    /// no other key built on, oldest first. Software shows them to the
    /// person, who keeps any they recognize (`identity.md#evaluating-a-log`,
    /// "The remover chooses what to keep").
    ///
    /// An entry that only lists a space key is never left out: left out,
    /// its listing would be invalid, and every space entry the key signed
    /// with that space key would stand for no key at all, witnessed or not
    /// (`spaces.md#authors`); it gives no power in the log. The remover
    /// chooses what to keep, and keeps these.
    pub fn unbuilt_on(&self, key: &KeyId) -> Vec<EntryId> {
        let mut left_out: HashSet<EntryId> = HashSet::new();
        let listing = |e: &IdentityEntry| {
            !e.ops().is_empty()
                && e.ops()
                    .iter()
                    .all(|o| matches!(o.body(), OpBody::AddSpaceKey { .. }))
        };
        for id in self.dag.log_order().iter().rev() {
            let mine = self
                .dag
                .get(id)
                .is_some_and(|e| e.signer() == *key && !listing(e));
            if mine && self.dag.children(id).iter().all(|c| left_out.contains(c)) {
                left_out.insert(*id);
            }
        }
        self.dag.log_order_of(&left_out)
    }

    /// Removes a lost or stolen key, keeping of what it wrote that no
    /// other key built on only `keep` and their past: the removal names as
    /// parents the heads of everything else, and the entries in `keep`.
    /// An entry in `keep` that is not one of [`unbuilt_on`](Self::unbuilt_on)
    /// is refused, so that nothing else is kept by mistake.
    pub fn remove_lost_key_keeping(
        &mut self,
        author: &dyn IdentitySigner,
        key: &KeyId,
        keep: &[EntryId],
    ) -> Result<IdentityEntry, Error> {
        self.check_removal(author, key)?;
        let unbuilt: HashSet<EntryId> = self.unbuilt_on(key).into_iter().collect();
        if keep.iter().any(|k| !unbuilt.contains(k)) {
            return Err(Error::Malformed(
                "only an entry of the lost key's that nothing builds on is chosen to keep",
            ));
        }
        // What is kept: everything not left out, and the past of each
        // entry chosen.
        let mut kept: HashSet<EntryId> = self
            .dag
            .log_order()
            .iter()
            .filter(|id| !unbuilt.contains(*id))
            .copied()
            .collect();
        for k in keep {
            kept.insert(*k);
            kept.extend(self.dag.ancestors(k));
        }
        // never what this device cannot check (D211)
        for x in self.unchecked_entries() {
            kept.remove(&x);
        }
        let parents = self.heads_of(&kept);
        let e = EntryBuilder::new(self.id, &parents)
            .op(IdentityOp::remove_key(*key))
            .sign(author)?;
        self.insert(e.clone())?;
        Ok(e)
    }

    /// The entries of `set` that nothing else in it descends from, in log
    /// order.
    /// The entries whose signature this software cannot check, signed by
    /// a key whose `add_key` names an algorithm it lacks, and every entry
    /// that descends from one (`identity.md#operations`, D211).
    pub fn unchecked_entries(&self) -> HashSet<EntryId> {
        let mut out: HashSet<EntryId> = HashSet::new();
        for id in self.dag.log_order() {
            let Some(e) = self.dag.get(id) else { continue };
            let lacked = self
                .gate
                .whole
                .get(&e.signer())
                .is_some_and(|(alg, _)| Algorithm::from_id(alg).is_none());
            if lacked || e.parents().iter().any(|p| out.contains(p)) {
                out.insert(*id);
            }
        }
        out
    }

    /// The parents a new entry names: the heads of what this device can
    /// check. It never names an entry whose signature it cannot check, nor
    /// one that descends from such an entry: one that was forged would
    /// never be taken by a device that has the algorithm, and what is
    /// built on it would wait for it for good (`identity.md#operations`,
    /// D211).
    pub fn parents_to_write(&self) -> Vec<EntryId> {
        let away = self.unchecked_entries();
        if away.is_empty() {
            return self.heads();
        }
        let rest: HashSet<EntryId> = self
            .dag
            .log_order()
            .iter()
            .filter(|id| !away.contains(*id))
            .copied()
            .collect();
        self.heads_of(&rest)
    }

    fn heads_of(&self, set: &HashSet<EntryId>) -> Vec<EntryId> {
        self.dag
            .log_order()
            .iter()
            .filter(|id| {
                set.contains(*id) && !self.dag.children(id).iter().any(|c| set.contains(c))
            })
            .copied()
            .collect()
    }

    /// The device and admin keys in effect that `key` added
    /// (`identity.md#evaluating-a-log`, "Keys added by a removed key"):
    /// they stay when `key` is removed, unless the person removes them
    /// too, and software shows them when it writes the removal.
    pub fn added_by(&self, key: &KeyId) -> Vec<KeyId> {
        let st = self.state();
        st.keys
            .values()
            .filter(|k| k.key != *key)
            .filter(|k| {
                self.dag
                    .get(&k.added_in)
                    .is_some_and(|e| e.signer() == *key)
            })
            .map(|k| k.key)
            .collect()
    }

    /// The root replacement in this log that removed root `key`, if any:
    /// an entry signed by `key`, valid, with an `add_key` of a new root and
    /// a `remove_key` of `key` (`identity.md#roots`). The first in log
    /// order, where there are two.
    pub fn replacement_of(&self, key: &KeyId) -> Option<EntryId> {
        let st = self.state();
        self.dag.log_order().iter().copied().find(|id| {
            let Some(e) = self.dag.get(id) else {
                return false;
            };
            let adds_root = e.ops().iter().any(|op| {
                matches!(op.body(), OpBody::AddKey { power, .. } if *power == Power::Root.value())
            });
            let removes = e
                .ops()
                .iter()
                .any(|op| matches!(op.body(), OpBody::RemoveKey { key: k } if k == key));
            e.signer() == *key && adds_root && removes && st.is_valid(id)
        })
    }

    /// The root `root` replaces itself with the root of `new`
    /// (`identity.md#roots`): one entry, signed by `root`, whose ops are
    /// exactly an `add_key` of the new root, with its proof and the new
    /// phrase's recovery public key, and a `remove_key` of `root`.
    ///
    /// With `apart_from`, the replacement's parents are the heads of every
    /// entry that does not descend from that entry, nor is it: this is
    /// how a person answers a replacement that was not theirs
    /// (`identity.md#contested-identities`, "Answering a theft"). Then the
    /// root need only have been in effect before `apart_from`; the
    /// identity is contested afterwards, or frozen if no guardians are
    /// named. Without it, the parents are the current heads and `root`
    /// must be in effect.
    pub fn replace_root(
        &mut self,
        root: &dyn IdentitySigner,
        new: &RecoveryPhrase,
        apart_from: Option<&EntryId>,
    ) -> Result<IdentityEntry, Error> {
        let me = root.fingerprint();
        let parents = match apart_from {
            None => {
                if !self.state().roots.contains_key(&me) {
                    return Err(Error::NotAuthorized("the key is not a root in effect"));
                }
                self.parents_to_write()
            }
            Some(hostile) => {
                if !self.dag.contains(hostile) {
                    return Err(Error::Malformed("the entry to answer is not in this log"));
                }
                let mut away = self.dag.descendants(hostile);
                away.insert(*hostile);
                away.extend(self.unchecked_entries());
                let rest: HashSet<EntryId> = self
                    .dag
                    .log_order()
                    .iter()
                    .filter(|id| !away.contains(*id))
                    .copied()
                    .collect();
                let parents = self.heads_of(&rest);
                // The root must have been a root there: it signed the
                // entry being answered, or it is in effect apart from it.
                let signed = self.dag.get(hostile).is_some_and(|e| e.signer() == me);
                if !signed && !self.state().roots.contains_key(&me) {
                    return Err(Error::NotAuthorized("the key is not a root in effect"));
                }
                parents
            }
        };
        let key = new.root_signing_key();
        let proof = add_key_proof(&key, &self.id, Power::Root, None)?;
        let recovery = new.recovery_key_pair();
        let e = EntryBuilder::new(self.id, &parents)
            .op(IdentityOp::add_key(
                key.public_key(),
                Algorithm::Root1,
                Power::Root,
                None,
                Some(proof),
                Some(recovery.public_key()),
            ))
            .op(IdentityOp::remove_key(me))
            .sign(root)?;
        self.insert(e.clone())?;
        Ok(e)
    }

    /// Sets `new` as the encryption key: wraps for every device and admin
    /// key in effect, recovery wraps to every root's recovery key, and a
    /// key chain carrying every tip ([`key_tips`](Self::key_tips)) among
    /// `held`, the keys the author holds, which must hold the current key
    /// if there is one (D172). A tip the author does not hold, the loser of
    /// a concurrent change whose wrap never reached it, it cannot chain,
    /// and does not wait for: the device that holds it writes the next key
    /// ([`HeldKeys::holds_unreached_tip`], D196).
    pub fn set_encryption_key(
        &mut self,
        author: &dyn IdentitySigner,
        new: &HybridKeyPair,
        held: &[HybridKeyPair],
    ) -> Result<IdentityEntry, Error> {
        let st = self.require(author, Power::Admin)?;
        let mut chained: Vec<&HybridKeyPair> = Vec::new();
        if let Some(cur) = &st.encryption_key {
            if held.is_empty() {
                return Err(Error::NoEncryptionKey);
            }
            let Some(k) = held.iter().find(|k| k.public_key() == &cur.public) else {
                return Err(Error::WrongKey);
            };
            chained.push(k);
        }
        for tip in self.key_tips() {
            if chained.iter().any(|k| k.public_key() == &tip) {
                continue;
            }
            if let Some(k) = held.iter().find(|k| k.public_key() == &tip) {
                chained.push(k);
            }
        }
        self.write_encryption_key(author, new, &chained)
    }

    /// The tips of the encryption keys at the log's heads: each key a valid
    /// `set_encryption_key` sets that no other valid one in the heads'
    /// causal past follows, the losers of a concurrent change included
    /// (D172, `identity.md#the-identity-encryption-key`). In log order.
    pub fn key_tips(&self) -> Vec<HybridPublicKey> {
        let st = self.state();
        let past = self.dag.ancestors_of(&self.heads());
        let setting: Vec<(EntryId, HybridPublicKey)> = self
            .dag
            .log_order_of(&past)
            .into_iter()
            .filter(|id| st.valid.contains(id))
            .filter_map(|id| {
                let e = self.dag.get(&id)?;
                let last = e.ops().iter().rev().find_map(|o| match o.body() {
                    OpBody::SetEncryptionKey { public, .. } => Some(public.clone()),
                    _ => None,
                })?;
                Some((id, last))
            })
            .collect();
        setting
            .iter()
            .filter(|(id, _)| {
                !setting
                    .iter()
                    .any(|(other, _)| other != id && self.dag.is_ancestor(id, other))
            })
            .map(|(_, k)| k.clone())
            .collect()
    }

    /// What an admin device writes when it finds a seal that is not the
    /// key it claims to be (`identity.md#the-identity-encryption-key`,
    /// "Checking"): `new` as the encryption key, with a key chain built
    /// from every key it holds, `held`, the current one among them or not.
    pub fn repair_encryption_key(
        &mut self,
        author: &dyn IdentitySigner,
        new: &HybridKeyPair,
        held: &[HybridKeyPair],
    ) -> Result<IdentityEntry, Error> {
        self.require(author, Power::Admin)?;
        let chained: Vec<&HybridKeyPair> = held.iter().collect();
        self.write_encryption_key(author, new, &chained)
    }

    fn write_encryption_key(
        &mut self,
        author: &dyn IdentitySigner,
        new: &HybridKeyPair,
        chained: &[&HybridKeyPair],
    ) -> Result<IdentityEntry, Error> {
        let st = self.require(author, Power::Admin)?;
        let mut wraps = Vec::new();
        for k in st.keys.values() {
            if let Some(link) = &k.link_key {
                wraps.push(make_wrap(new, &k.key, link, &self.id));
            }
        }
        let mut recovery_wraps = Vec::new();
        for r in st.roots.values() {
            if let Some(rk) = &r.recovery_key {
                recovery_wraps.push(seal(
                    rk,
                    &new.secret_bytes()[..],
                    &context(RECOVERY_WRAP_CONTEXT, &self.id),
                ));
            }
        }
        // and to the guardian key of the policy in effect
        for p in &st.current_policies {
            if let Some(gk) = self.policy(p).and_then(|p| p.guardian_key) {
                recovery_wraps.push(seal(
                    &gk,
                    &new.secret_bytes()[..],
                    &context(RECOVERY_WRAP_CONTEXT, &self.id),
                ));
            }
        }
        let chain: Vec<Sealed> = chained
            .iter()
            .map(|k| {
                seal(
                    new.public_key(),
                    &k.secret_bytes()[..],
                    &context(KEY_CHAIN_CONTEXT, &self.id),
                )
            })
            .collect();
        self.append(
            author,
            vec![IdentityOp::set_encryption_key(
                new.public_key(),
                &wraps,
                &recovery_wraps,
                &chain,
            )],
        )
    }

    fn binding_of(&self, entry: &IdentityEntry) -> [u8; 32] {
        if entry.is_genesis() {
            self.root0
        } else {
            self.id
        }
    }

    /// Opens the current encryption key with a device's link key, from a
    /// wrap in any valid entry.
    pub fn open_encryption_key(&self, device: &DeviceKeys) -> Result<HybridKeyPair, Error> {
        let st = self.state();
        let cur = st.encryption_key.as_ref().ok_or(Error::NoEncryptionKey)?;
        let fp = cur.public.fingerprint();
        let me = device.key();
        for e in self.entries() {
            if !st.is_valid(&e.id()) {
                continue;
            }
            for op in e.ops() {
                let wraps = match op.body() {
                    OpBody::SetEncryptionKey { wraps, .. } | OpBody::Wrap { wraps } => wraps,
                    _ => continue,
                };
                for w in wraps {
                    if w.target != me || w.fingerprint != fp {
                        continue;
                    }
                    let ctx = context(WRAP_CONTEXT, &self.binding_of(e));
                    if let Ok(kp) = open_key(&device.link, &w.sealed, &ctx) {
                        if kp.public_key() == &cur.public {
                            return Ok(kp);
                        }
                        return Err(Error::WrongKey);
                    }
                }
            }
        }
        Err(Error::NoEncryptionKey)
    }

    /// Opens the current encryption key with the recovery phrase, from the
    /// latest recovery wrap made to its recovery key.
    pub fn open_with_phrase(&self, phrase: &RecoveryPhrase) -> Result<HybridKeyPair, Error> {
        let st = self.state();
        let cur = st.encryption_key.as_ref().ok_or(Error::NoEncryptionKey)?;
        let rk = phrase.recovery_key_pair();
        let e = self.get(&cur.entry).ok_or(Error::NoEncryptionKey)?;
        for op in e.ops() {
            if let OpBody::SetEncryptionKey { recovery_wraps, .. } = op.body() {
                let ctx = context(RECOVERY_WRAP_CONTEXT, &self.binding_of(e));
                for s in recovery_wraps {
                    if let Ok(kp) = open_key(&rk, s, &ctx) {
                        if kp.public_key() == &cur.public {
                            return Ok(kp);
                        }
                    }
                }
            }
        }
        Err(Error::NoEncryptionKey)
    }

    /// Every earlier encryption key reachable from `key` through key
    /// chains, `key` included, newest first. A chain record that is not
    /// the key it claims to be is passed over
    /// ([`IdentityLog::open_keys`] says which).
    pub fn key_chain(&self, key: HybridKeyPair) -> Vec<HybridKeyPair> {
        self.follow_chains(vec![key], &mut Vec::new())
    }

    /// The encryption keys `device` holds: those wrapped for it in valid
    /// entries, and every earlier key their key chains reach. Each seal it
    /// opens is checked to be the key it claims to be
    /// (`identity.md#the-identity-encryption-key`, "Checking"): a wrap,
    /// the key its fingerprint names; a key chain record, the key of a
    /// `set_encryption_key` in its entry's causal past. A seal made to a
    /// key the device holds that does not open is wrong too.
    pub fn open_keys(&self, device: &DeviceKeys) -> HeldKeys {
        let st = self.state();
        let me = device.key();
        let mut wrong = Vec::new();
        let mut wrapped: Vec<HybridKeyPair> = Vec::new();
        let mut seen: HashSet<[u8; 32]> = HashSet::new();
        for e in self.entries() {
            if !st.is_valid(&e.id()) {
                continue;
            }
            for op in e.ops() {
                let wraps = match op.body() {
                    OpBody::SetEncryptionKey { wraps, .. } | OpBody::Wrap { wraps } => wraps,
                    _ => continue,
                };
                for w in wraps.iter().filter(|w| w.target == me) {
                    let ctx = context(WRAP_CONTEXT, &self.binding_of(e));
                    match open_key(&device.link, &w.sealed, &ctx) {
                        Ok(kp) if kp.public_key().fingerprint() == w.fingerprint => {
                            if seen.insert(w.fingerprint) {
                                wrapped.push(kp);
                            }
                        }
                        _ => {
                            if !wrong.contains(&e.id()) {
                                wrong.push(e.id());
                            }
                        }
                    }
                }
            }
        }
        let current = st.encryption_key.as_ref().map(|k| k.public.fingerprint());
        // newest first, and the current key first of all, where it is held
        wrapped.reverse();
        if let Some(i) = wrapped
            .iter()
            .position(|k| Some(k.public_key().fingerprint()) == current)
        {
            let k = wrapped.remove(i);
            wrapped.insert(0, k);
        }
        let keys = self.follow_chains(wrapped, &mut wrong);
        let held_current = keys
            .first()
            .is_some_and(|k| Some(k.public_key().fingerprint()) == current);
        let reached: HashSet<[u8; 32]> = if held_current {
            let first = HybridKeyPair::from_secret_bytes(&keys[0].secret_bytes());
            self.follow_chains(vec![first], &mut Vec::new())
                .iter()
                .map(|k| k.public_key().fingerprint())
                .collect()
        } else {
            HashSet::new()
        };
        let all_reached = held_current
            && keys
                .iter()
                .all(|k| reached.contains(&k.public_key().fingerprint()));
        HeldKeys {
            keys,
            wrong,
            all_reached,
            held_current,
        }
    }

    /// `start`, and every key their key chains reach, in that order. A
    /// record that is not the key it claims to be is not followed, and its
    /// entry is put in `wrong`.
    fn follow_chains(
        &self,
        start: Vec<HybridKeyPair>,
        wrong: &mut Vec<EntryId>,
    ) -> Vec<HybridKeyPair> {
        let mut out = start;
        let mut seen: HashSet<[u8; 32]> =
            out.iter().map(|k| k.public_key().fingerprint()).collect();
        let mut i = 0;
        while i < out.len() {
            let fp = out[i].public_key().fingerprint();
            let mut found = Vec::new();
            for e in self.entries() {
                for op in e.ops() {
                    let OpBody::SetEncryptionKey {
                        public, key_chain, ..
                    } = op.body()
                    else {
                        continue;
                    };
                    if public.fingerprint() != fp || key_chain.is_empty() {
                        continue;
                    }
                    let earlier = self.keys_before(&e.id());
                    let ctx = context(KEY_CHAIN_CONTEXT, &self.binding_of(e));
                    for s in key_chain {
                        match open_key(&out[i], s, &ctx) {
                            Ok(kp) if earlier.contains(&kp.public_key().fingerprint()) => {
                                if seen.insert(kp.public_key().fingerprint()) {
                                    found.push(kp);
                                }
                            }
                            _ => {
                                if !wrong.contains(&e.id()) {
                                    wrong.push(e.id());
                                }
                            }
                        }
                    }
                }
            }
            out.extend(found);
            i += 1;
        }
        out
    }

    /// The fingerprints of the keys `set_encryption_key` sets in the
    /// causal past of `entry`: those its key chain may carry.
    fn keys_before(&self, entry: &EntryId) -> HashSet<[u8; 32]> {
        let mut out = HashSet::new();
        for a in self.dag.ancestors(entry) {
            let Some(e) = self.dag.get(&a) else { continue };
            for op in e.ops() {
                if let OpBody::SetEncryptionKey { public, .. } = op.body() {
                    out.insert(public.fingerprint());
                }
            }
        }
        out
    }
}

/// The encryption keys a device holds ([`IdentityLog::open_keys`]).
pub struct HeldKeys {
    /// Every key it holds: the current one first, where it holds it.
    pub keys: Vec<HybridKeyPair>,
    /// The entries with a seal for it that is not the key it claims to be:
    /// a wrap made to the device, or a key chain record made to a key it
    /// holds.
    pub wrong: Vec<EntryId>,
    /// Whether it holds the current key, and every key it holds is reached
    /// from it through key chains that are right. When a seal was wrong
    /// and this is false, an admin device writes a new key with a chain of
    /// every key it holds ([`IdentityLog::repair_encryption_key`]).
    pub all_reached: bool,
    /// Whether it holds the current key.
    pub held_current: bool,
}

impl HeldKeys {
    /// Whether an admin device should write a new key with a correct
    /// chain: a seal was wrong, and what this device holds is not all
    /// reached from the current key.
    pub fn needs_repair(&self) -> bool {
        !self.wrong.is_empty() && !self.all_reached
    }

    /// Whether this device holds a key, a tip once, that the current key's
    /// chain does not reach, such as the loser of a concurrent change it
    /// set itself and whose wrap the writer of the next never got: then it
    /// writes the next `set_encryption_key`, chaining it with every other
    /// key it holds (D196, `identity.md#the-identity-encryption-key`). It
    /// can tell only while it holds the current key.
    pub fn holds_unreached_tip(&self) -> bool {
        self.held_current && !self.all_reached
    }
}

fn make_wrap(
    enc: &HybridKeyPair,
    target: &KeyId,
    link: &HybridPublicKey,
    binding: &[u8; 32],
) -> Wrap {
    Wrap {
        target: *target,
        fingerprint: enc.public_key().fingerprint(),
        sealed: seal(
            link,
            &enc.secret_bytes()[..],
            &context(WRAP_CONTEXT, binding),
        ),
    }
}

fn open_key(with: &HybridKeyPair, sealed: &Sealed, ctx: &[u8]) -> Result<HybridKeyPair, Error> {
    let pt = open(with, sealed, ctx)?;
    let secret: Zeroizing<[u8; cardinal_crypto::hybrid::SECRET_LEN]> = Zeroizing::new(
        pt[..]
            .try_into()
            .map_err(|_| Error::Malformed("sealed key material has the wrong length"))?,
    );
    Ok(HybridKeyPair::from_secret_bytes(&secret))
}

/// The commitment to guardian `guardian` with `salt`.
pub fn guardian_commitment(salt: &[u8; 32], guardian: &EntryId) -> [u8; 32] {
    keyed_hash_parts(salt, &[GUARDIAN_COMMITMENT, guardian])
}

/// Evaluates several identity logs together, each with the others at hand:
/// a guardian's confirmation is an entry in the guardian's own log, so what
/// a log means can depend on logs beside it. Returns one state for each
/// log, in the order given. A space judges its authors by these
/// (`spaces.md#authors`: "the whole log the verifier holds").
pub fn evaluate_together(logs: &[&IdentityLog]) -> Vec<IdentityState> {
    let plan = gather(logs);
    let owned = plan.owned();
    let refs = plan.refs(&owned);
    let conv = Conversion::new(&refs);
    refs[..plan.given].iter().map(|l| conv.state(l)).collect()
}

/// The model world of several identity logs, to which a space's entries can
/// be added for evaluation by the `space` program. Symbols are the lowercase
/// hex of ids and keys, so symbols compare as the bytes they stand for.
pub fn model_world(logs: &[&IdentityLog]) -> World {
    let plan = gather(logs);
    let owned = plan.owned();
    let refs = plan.refs(&owned);
    Conversion::new(&refs).world
}

/// Logs to evaluate together: those given, then the logs attached to them,
/// each identity once. Where one identity's entries come from more than
/// one place, they are merged into a log of their own.
struct Gathered<'a> {
    /// Each identity's sources, in order: the given logs first.
    sources: Vec<Vec<&'a IdentityLog>>,
    /// How many of them were given (deduplicated).
    given: usize,
}

fn gather<'a>(logs: &[&'a IdentityLog]) -> Gathered<'a> {
    let mut order: Vec<EntryId> = Vec::new();
    let mut sources: HashMap<EntryId, Vec<&'a IdentityLog>> = HashMap::new();
    let mut add = |l: &'a IdentityLog, order: &mut Vec<EntryId>| {
        let v = sources.entry(l.id).or_insert_with(|| {
            order.push(l.id);
            Vec::new()
        });
        v.push(l);
    };
    for l in logs {
        add(l, &mut order);
    }
    let given = order.len();
    for l in logs {
        for a in l.attached.values() {
            add(a, &mut order);
        }
    }
    Gathered {
        sources: order
            .iter()
            .map(|id| sources.remove(id).expect("added"))
            .collect(),
        given,
    }
}

impl<'a> Gathered<'a> {
    /// The merged logs, for identities with more than one source, in order.
    fn owned(&self) -> Vec<IdentityLog> {
        self.sources
            .iter()
            .filter(|s| s.len() > 1)
            .map(|s| {
                let first = s[0];
                let genesis = first.get(&first.id).expect("genesis").clone();
                let mut log = IdentityLog::from_genesis(genesis).expect("a checked genesis");
                for l in s {
                    for e in l.entries().chain(l.dag.held_values()) {
                        let _ = log.insert(e.clone());
                    }
                }
                log
            })
            .collect()
    }

    fn refs<'b>(&self, owned: &'b [IdentityLog]) -> Vec<&'b IdentityLog>
    where
        'a: 'b,
    {
        let mut next = 0;
        self.sources
            .iter()
            .map(|s| {
                if s.len() > 1 {
                    next += 1;
                    &owned[next - 1]
                } else {
                    s[0]
                }
            })
            .collect()
    }
}

/// Real entries of several logs, converted to the model's world.
struct Conversion<'a> {
    world: World,
    logs: HashMap<EntryId, &'a IdentityLog>,
}

impl<'a> Conversion<'a> {
    fn new(logs: &[&'a IdentityLog]) -> Conversion<'a> {
        let mut world = World::new();
        let all: HashMap<EntryId, (&'a IdentityLog, &'a IdentityEntry)> = logs
            .iter()
            .flat_map(|l| l.entries().map(move |e| (e.id(), (*l, e))))
            .collect();
        // which policy each decision acts under
        let mut under: HashMap<EntryId, EntryId> = HashMap::new();
        for (id, (_, e)) in &all {
            if e.is_genesis() {
                continue;
            }
            for op in e.ops() {
                match op.body() {
                    OpBody::Recover { policy, .. } => {
                        under.insert(*id, *policy);
                    }
                    OpBody::SetRecovery {
                        changes: Some(p), ..
                    } => {
                        under.insert(*id, *p);
                    }
                    _ => {}
                }
            }
        }
        // guardians revealed by their commitments: policy -> identities;
        // and the confirmations whose own position and salt open the
        // commitment, (entry, decision): one that does not counts for
        // nothing, even from a guardian another act revealed
        // (`identity.md#hidden-guardians`)
        let mut revealed: HashMap<EntryId, BTreeSet<EntryId>> = HashMap::new();
        let mut opened: HashSet<(EntryId, EntryId)> = HashSet::new();
        for (l, e) in all.values() {
            for op in e.ops() {
                let (d, pos, salt) = match op.body() {
                    OpBody::Endorse {
                        decision,
                        position,
                        salt,
                    }
                    | OpBody::Confirm {
                        decision,
                        position,
                        salt,
                        ..
                    } => (decision, *position, salt),
                    _ => continue,
                };
                let confirms = matches!(op.body(), OpBody::Confirm { .. });
                let Some(p) = under.get(d) else { continue };
                let Some((_, pe)) = all.get(p) else { continue };
                for pop in pe.ops() {
                    if let OpBody::SetRecovery { commitments, .. } = pop.body() {
                        let ok = pos >= 1
                            && (pos as usize) <= commitments.len()
                            && commitments[pos as usize - 1] == guardian_commitment(salt, &l.id);
                        if ok {
                            revealed.entry(*p).or_default().insert(l.id);
                            if confirms {
                                opened.insert((e.id(), *d));
                            }
                        }
                    }
                }
            }
        }
        // A confirmation is a reference to another log's entry only where
        // it can count: it names a decision (a `recover`, or a
        // `set_recovery` after genesis) of another log, its signer is a
        // key its own log names, and its position and salt open a
        // commitment of the decision's policy. Anything else reads as an
        // endorsement, so that no entry can make others wait on what it
        // names.
        let decisions: HashSet<EntryId> = under.keys().copied().collect();
        let mut named: HashMap<EntryId, HashSet<KeyId>> = HashMap::new();
        for (l, e) in all.values() {
            for op in e.ops() {
                match op.body() {
                    OpBody::AddKey { key, .. } => {
                        named.entry(l.id).or_default().insert(*key);
                    }
                    OpBody::Recover { root, .. } => {
                        named.entry(l.id).or_default().insert(*root);
                    }
                    _ => {}
                }
            }
        }
        let refers = |l: &IdentityLog, e: &IdentityEntry, d: &EntryId| {
            decisions.contains(d)
                && opened.contains(&(e.id(), *d))
                && all.get(d).is_some_and(|(dl, _)| dl.id != l.id)
                && named.get(&l.id).is_some_and(|k| k.contains(&e.signer()))
        };
        // insert in an order that puts parents and confirmed decisions
        // first
        let mut queues: Vec<Vec<&IdentityEntry>> = logs
            .iter()
            .map(|l| {
                let mut v: Vec<&IdentityEntry> = l.entries().collect();
                v.reverse();
                v
            })
            .collect();
        let mut placed: HashSet<EntryId> = HashSet::new();
        loop {
            let mut progress = false;
            for (li, q) in queues.iter_mut().enumerate() {
                while let Some(e) = q.last() {
                    let waits = e.ops().iter().any(|o| match o.body() {
                        OpBody::Confirm { decision, .. } => {
                            refers(logs[li], e, decision) && !placed.contains(decision)
                        }
                        _ => false,
                    });
                    if waits {
                        break;
                    }
                    let e = q.pop().expect("entry");
                    let ok = |d: &EntryId| refers(logs[li], e, d);
                    let entry = convert(&mut world, logs[li], e, &ok, &revealed);
                    mark_unknown_base(&mut world, e, entry.id);
                    world
                        .put(entry)
                        .expect("parents and decisions are placed first");
                    placed.insert(e.id());
                    progress = true;
                }
            }
            if progress {
                continue;
            }
            // Confirmations waiting on each other in a cycle: the first one
            // blocked is placed with its confirmations read as endorsements,
            // rather than leaving it and everything after it out.
            let Some(li) = queues.iter().position(|q| !q.is_empty()) else {
                break;
            };
            let e = queues[li].pop().expect("entry");
            let entry = convert(&mut world, logs[li], e, &|_| false, &revealed);
            mark_unknown_base(&mut world, e, entry.id);
            world.put(entry).expect("parents are placed first");
            placed.insert(e.id());
        }
        Conversion {
            world,
            logs: logs.iter().map(|l| (l.id, *l)).collect(),
        }
    }

    fn id_of(&self, s: u32) -> [u8; 32] {
        hex_decode(self.world.name(s)).try_into().unwrap_or([0; 32])
    }

    fn state(&self, log: &IdentityLog) -> IdentityState {
        let w = &self.world;
        let ident = w.get_sym(&hex_encode(&log.id)).expect("identity");
        // every algorithm this software has is `None` in the world, so a
        // device with none named lacks every other (D211)
        let r = model::evaluate_identity_with(w, ident, &w.all(), Some(&BTreeSet::new()));
        let pair = |t: &[Val]| match t {
            [Val::Sym(a), Val::Sym(b)] => Some((self.id_of(*a), self.id_of(*b))),
            _ => None,
        };
        let valid: HashSet<EntryId> = r.unary("valid").iter().map(|s| self.id_of(*s)).collect();
        // what each key's adding op said
        let mut added: HashMap<KeyId, (u64, Option<HybridPublicKey>, Option<HybridPublicKey>)> =
            HashMap::new();
        for e in log.entries() {
            for op in e.ops() {
                if let OpBody::AddKey {
                    key,
                    power,
                    link_key,
                    recovery_key,
                    ..
                } = op.body()
                {
                    added
                        .entry(*key)
                        .or_insert((*power, link_key.clone(), recovery_key.clone()));
                }
                // a recovery names its root only if that root signed it
                // (`power0` in `model/rules.md`)
                if let OpBody::Recover {
                    root, recovery_key, ..
                } = op.body()
                {
                    if e.signer() == *root {
                        added
                            .entry(*root)
                            .or_insert((3, None, recovery_key.clone()));
                    }
                }
            }
        }
        let mut keys = BTreeMap::new();
        let effective: HashSet<KeyId> = r
            .unary("effective")
            .iter()
            .map(|s| self.id_of(*s))
            .collect();
        for t in r.rel("key_added") {
            let Some((k, e)) = pair(t) else { continue };
            if !effective.contains(&k) {
                continue;
            }
            let Some((p, link, _)) = added.get(&k) else {
                continue;
            };
            let Some(power) = Power::from_u64(*p) else {
                continue;
            };
            keys.entry(k).or_insert(KeyInfo {
                key: k,
                power,
                link_key: link.clone(),
                recovery_key: None,
                added_in: e,
            });
        }
        let mut roots = BTreeMap::new();
        for s in r.unary("root_eff") {
            let k = self.id_of(s);
            let rk = added.get(&k).and_then(|a| a.2.clone());
            let added_in = log
                .entries()
                .find(|e| {
                    e.ops().iter().any(|o| match o.body() {
                        OpBody::AddKey { key, .. } => *key == k,
                        OpBody::Recover { root, .. } => *root == k,
                        _ => false,
                    })
                })
                .map(|e| e.id())
                .unwrap_or(log.id);
            roots.insert(
                k,
                KeyInfo {
                    key: k,
                    power: Power::Root,
                    link_key: None,
                    recovery_key: rk,
                    added_in,
                },
            );
        }
        let encryption_key = r.unary("current_key").into_iter().next().and_then(|s| {
            let entry = self.id_of(s);
            // of two in one entry, the later in its op list
            log.get(&entry)?
                .ops()
                .iter()
                .rev()
                .find_map(|o| match o.body() {
                    OpBody::SetEncryptionKey { public, .. } => Some(EncryptionKeyInfo {
                        entry,
                        public: public.clone(),
                    }),
                    _ => None,
                })
        });
        let current = encryption_key.as_ref().map(|k| k.public.fingerprint());
        let mut other_encryption_keys: Vec<[u8; 32]> = log
            .entries()
            .flat_map(|e| e.ops())
            .filter_map(|o| match o.body() {
                OpBody::SetEncryptionKey { public, .. } => Some(public.fingerprint()),
                _ => None,
            })
            .filter(|k| Some(*k) != current)
            .collect();
        other_encryption_keys.sort_unstable();
        other_encryption_keys.dedup();
        let _ = &self.logs;
        let st = IdentityState {
            identity: log.id,
            frozen: r.frozen,
            contested: r.contested,
            past_cut: r.unary("past_cut").iter().map(|s| self.id_of(*s)).collect(),
            valid,
            keys,
            roots,
            encryption_key,
            other_encryption_keys,
            current_policies: r
                .unary("current_policy")
                .iter()
                .map(|s| self.id_of(*s))
                .collect(),
            in_effect: r
                .unary("in_effect")
                .iter()
                .map(|s| self.id_of(*s))
                .collect(),
            effective_at: r.rel("effective_at").filter_map(pair).collect(),
            removed: r.unary("removed").iter().map(|s| self.id_of(*s)).collect(),
            removed_at: r.rel("removed_at").filter_map(pair).collect(),
            removal: r.rel("removal").filter_map(pair).collect(),
            unknown_base: None,
            base_undecided: false,
            unknown_algorithm: None,
            space_keys: Vec::new(),
            space_keys_held: held_space_keys(log),
            space_at: HashMap::new(),
            space_owner_at: HashMap::new(),
        };
        let (space_keys, space_at) = space_keys_of(log, &st);
        let space_owner_at = space_at
            .iter()
            .map(|((k, q, h), sk)| ((crate::suites::space_key_name(q, sk), *q, *h), *k))
            .collect();
        let st = IdentityState {
            space_keys,
            space_at,
            space_owner_at,
            ..st
        };
        if r.unjudged {
            return IdentityState::unchecked(log.id, HeldBase::Algorithm(lacked_algorithm(log)));
        }
        match held_base(log, &st) {
            Some(held) => IdentityState::unchecked(log.id, held),
            None => st,
        }
    }
}

/// Every space key an entry of `log` lists, valid or not, less those its
/// suite refuses ([`IdentityState::space_key_held`]).
fn held_space_keys(log: &IdentityLog) -> Vec<([u8; 32], Vec<u8>)> {
    let mut out: Vec<([u8; 32], Vec<u8>)> = Vec::new();
    for e in log.entries() {
        for op in e.ops() {
            if let OpBody::AddSpaceKey { suite, public, .. } = op.body() {
                let k = (*suite, public.clone());
                if !crate::suites::refuses_space_key(suite, public) && !out.contains(&k) {
                    out.push(k);
                }
            }
        }
    }
    out
}

/// The space keys `log` lists, and which each key has at each head
/// (`identity.md#space-keys`): from the `add_space_key` ops of its valid
/// entries, less those their suite refuses. At a head where a key is in
/// effect, the keys listed for it and a suite by entries that are the head
/// or in its past are its space key there if they are all the same bytes,
/// and none if they differ.
#[allow(clippy::type_complexity)]
fn space_keys_of(
    log: &IdentityLog,
    st: &IdentityState,
) -> (
    Vec<SpaceKeyInfo>,
    HashMap<(KeyId, [u8; 32], EntryId), Vec<u8>>,
) {
    let mut listed = Vec::new();
    for &e in log.dag().log_order() {
        if !st.valid.contains(&e) {
            continue;
        }
        let Some(entry) = log.dag().get(&e) else {
            continue;
        };
        for op in entry.ops() {
            if let OpBody::AddSpaceKey { key, suite, public } = op.body() {
                if !crate::suites::refuses_space_key(suite, public) {
                    listed.push(SpaceKeyInfo {
                        entry: e,
                        key: *key,
                        suite: *suite,
                        public: public.clone(),
                    });
                }
            }
        }
    }
    let mut at: HashMap<(KeyId, [u8; 32], EntryId), Option<Vec<u8>>> = HashMap::new();
    for (key, head) in &st.effective_at {
        for l in listed.iter().filter(|l| l.key == *key) {
            if !log.dag().is_ancestor_or_self(&l.entry, head) {
                continue;
            }
            at.entry((*key, l.suite, *head))
                .and_modify(|k| {
                    if k.as_deref() != Some(&l.public[..]) {
                        *k = None;
                    }
                })
                .or_insert_with(|| Some(l.public.clone()));
        }
    }
    let at = at.into_iter().filter_map(|(k, v)| Some((k, v?))).collect();
    (listed, at)
}

/// Why a log is held unjudged as a whole.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HeldBase {
    /// It names a base this software does not know.
    Unknown([u8; 32]),
    /// Two `set_protocol`s name different bases, and nothing settles them.
    Undecided,
    /// An `add_key` names an algorithm this software does not have (D183).
    Algorithm([u8; 32]),
}

/// Whether `log` is held unjudged as a whole, and why
/// (`evolution.md#declaring-what-you-speak`,
/// `#a-base-a-device-does-not-know`). Of the protocol records that count,
/// the genesis's and those of `set_protocol`s in entries valid or in
/// effect by the rules:
///
/// - the first that names a base this software does not know holds it,
///   since such a log is not read in part (D112);
/// - else two `set_protocol`s, neither in the other's causal past, naming
///   different bases, hold it, unless one whose causal past holds both
///   settles them (D152). Settled, with every base named known, the whole
///   log is judged from its genesis, as `st` already has it.
///
/// This software knows one base, so two naming different bases always
/// name one it does not know, and the first rule decides.
fn held_base(log: &IdentityLog, st: &IdentityState) -> Option<HeldBase> {
    let counts = |e: &IdentityEntry| {
        e.is_genesis() || st.valid.contains(&e.id()) || st.in_effect.contains(&e.id())
    };
    let mut sets: Vec<(EntryId, [u8; 32])> = Vec::new();
    for e in log.entries().filter(|e| counts(e)) {
        if let Some(p) = e.protocol() {
            if !crate::entry::known_base(&p.base) {
                return Some(HeldBase::Unknown(p.base));
            }
        }
        for op in e.ops() {
            if let OpBody::SetProtocol { protocol } = op.body() {
                if !crate::entry::known_base(&protocol.base) {
                    return Some(HeldBase::Unknown(protocol.base));
                }
                sets.push((e.id(), protocol.base));
            }
        }
    }
    let dag = log.dag();
    let apart =
        |a: &EntryId, b: &EntryId| a != b && !dag.is_ancestor(a, b) && !dag.is_ancestor(b, a);
    let undecided = sets.iter().enumerate().any(|(i, (a, base_a))| {
        sets[i + 1..].iter().any(|(b, base_b)| {
            base_a != base_b
                && apart(a, b)
                && !sets
                    .iter()
                    .any(|(c, _)| dag.is_ancestor(a, c) && dag.is_ancestor(b, c))
        })
    });
    undecided.then_some(HeldBase::Undecided)
}

/// The first algorithm this software lacks that an `add_key` of `log`
/// names, to say why a log is held (D211); zeros where none does, as when
/// only a guardian's log is held so.
fn lacked_algorithm(log: &IdentityLog) -> [u8; 32] {
    log.entries()
        .flat_map(|e| e.ops())
        .find_map(|op| match op.body() {
            OpBody::AddKey { algorithm, .. } if Algorithm::from_id(algorithm).is_none() => {
                Some(*algorithm)
            }
            _ => None,
        })
        .unwrap_or([0; 32])
}

/// Marks `e`, put in the world as `x`, where its protocol record names a
/// base this software does not know: a guardian's log is held as of a
/// confirmation that has it in its past (`model::World::mark_unknown_base`).
fn mark_unknown_base(w: &mut World, e: &IdentityEntry, x: model::Sym) {
    let unknown = |p: &crate::Protocol| !crate::entry::known_base(&p.base);
    let names = e.protocol().is_some_and(unknown)
        || e.ops().iter().any(|op| match op.body() {
            OpBody::SetProtocol { protocol } => unknown(protocol),
            _ => false,
        });
    if names {
        w.mark_unknown_base(x);
    }
}

fn convert(
    w: &mut World,
    log: &IdentityLog,
    e: &IdentityEntry,
    refers: &dyn Fn(&EntryId) -> bool,
    revealed: &HashMap<EntryId, BTreeSet<EntryId>>,
) -> model::Entry {
    let mut sym = |b: &[u8; 32]| w.sym(&hex_encode(b));
    let id = e.id();
    let binding = if e.is_genesis() { log.root0 } else { log.id };
    let mut ops = Vec::new();
    for op in e.ops() {
        ops.push(match op.body() {
            OpBody::AddKey {
                key,
                public,
                algorithm,
                power,
                link_key,
                proof,
                recovery_key,
            } => {
                let genesis_root = e.is_genesis() && *power == 3 && *key == e.signer();
                let shape = match power {
                    1 | 2 => link_key.is_some(),
                    3 => recovery_key.is_some(),
                    _ => false,
                };
                // A key of an algorithm this software lacks: its proof
                // cannot be checked, so the op is read as written, and the
                // key signs nothing here (`identity.md#operations`, D211).
                let lacked = Algorithm::from_id(algorithm).is_none();
                let proved = genesis_root
                    || lacked && proof.is_some()
                    || Algorithm::from_id(algorithm).is_some_and(|a| {
                        proof.as_ref().is_some_and(|p| {
                            check_add_key_proof(&binding, a, public, *power, link_key.as_ref(), p)
                        })
                    });
                if shape && proved {
                    Op::Add {
                        key: sym(key),
                        power: *power as i64,
                        alg: lacked.then(|| sym(algorithm)),
                    }
                } else {
                    Op::Invalid
                }
            }
            OpBody::RemoveKey { key } => Op::Rem { key: sym(key) },
            OpBody::SetEncryptionKey { .. } => Op::Sek,
            OpBody::Wrap { .. } => Op::Wrap,
            OpBody::SetRecovery {
                commitments,
                threshold,
                changes,
                controller,
                ..
            } => Op::Policy {
                changes: changes.as_ref().map(&mut sym),
                guardians: revealed
                    .get(&id)
                    .into_iter()
                    .flatten()
                    .map(&mut sym)
                    .collect(),
                slots: commitments.len(),
                threshold: (*threshold).min(i64::MAX as u64) as i64,
                controller: controller.as_ref().map(&mut sym),
            },
            OpBody::Recover {
                root, keep, policy, ..
            } => Op::Recover {
                root: sym(root),
                keeps: keep.iter().map(&mut sym).collect(),
                policy: sym(policy),
            },
            OpBody::Endorse { .. } => Op::Endorse,
            OpBody::Confirm { decision, .. } => {
                if refers(decision) {
                    Op::Confirm {
                        decision: sym(decision),
                    }
                } else {
                    Op::Endorse
                }
            }
            OpBody::Object { .. } => Op::Object,
            // it changes nothing the rules read; admins and roots only
            OpBody::SetProtocol { .. } => Op::Protocol,
            // Whatever its suite makes of the key, it changes nothing the
            // rules read: a suite never makes an identity entry invalid
            // (D136, `identity.md#space-keys`)
            OpBody::AddSpaceKey { key, .. } => Op::SpaceKey { key: sym(key) },
            // an op nobody defined, an extension's included (D104)
            OpBody::Malformed => Op::Invalid,
        });
    }
    model::Entry {
        id: sym(&id),
        log: sym(&log.id),
        parents: e.parents().iter().map(&mut sym).collect(),
        signer: sym(&e.signer()),
        ops,
        author: None,
        head: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[allow(unused_imports)]
    use cardinal_crypto::suite::{Algorithm, IdentitySigner, ADD_KEY_CONTEXT};
    #[allow(unused_imports)]
    use cardinal_crypto::RootKey;

    /// A second log holding the same entries.
    fn copy(log: &IdentityLog) -> IdentityLog {
        let order = log.dag().log_order().to_vec();
        let genesis = log.get(&order[0]).unwrap().clone();
        let mut out = IdentityLog::from_genesis(genesis).unwrap();
        for id in &order[1..] {
            out.insert(log.get(id).unwrap().clone()).unwrap();
        }
        out
    }

    fn phrase(n: u8) -> RecoveryPhrase {
        RecoveryPhrase::from_entropy(&[n; 32])
    }

    /// An admin key that added a device, and the root that can remove it.
    fn a_key_with_a_last_entry() -> (IdentityLog, DeviceKeys, DeviceKeys, DeviceKeys, RootKey) {
        let d1 = DeviceKeys::generate();
        let Created {
            mut log,
            phrase,
            encryption,
        } = IdentityLog::create_with(phrase(3), &d1, HybridKeyPair::generate()).unwrap();
        let root = phrase.root_signing_key();
        let (admin, added) = (DeviceKeys::generate(), DeviceKeys::generate());
        log.add_key(
            &d1.signing,
            &admin.request(&log.id(), Power::Admin).unwrap(),
            Some(&encryption),
        )
        .unwrap();
        log.add_key(
            &admin.signing,
            &added.request(&log.id(), Power::Device).unwrap(),
            Some(&encryption),
        )
        .unwrap();
        (log, d1, admin, added, root)
    }

    fn space_key_op(key: KeyId, suite: [u8; 32], public: &[u8]) -> IdentityOp {
        IdentityOp::from_record(
            cardinal_encoding::Record::new()
                .with(0, 11u32)
                .with(1, key)
                .with(2, suite)
                .with(3, public.to_vec()),
        )
    }

    fn appended_valid(
        log: &mut IdentityLog,
        by: &dyn IdentitySigner,
        ops: Vec<IdentityOp>,
    ) -> bool {
        let e = log.append(by, ops).unwrap();
        log.state().is_valid(&e.id())
    }

    /// D137 (`identity.md#operations`): a root's `add_key` that carries a
    /// link key (field 3) is allowed to no key, whatever its proof covers.
    /// A root's replacement written so replaces nothing; the same entry
    /// without the link key does.
    #[test]
    fn a_root_added_with_a_link_key_is_no_root() {
        let (mut log, _d1, _admin, _added, root) = a_key_with_a_last_entry();
        let next = phrase(30);
        let key = next.root_signing_key();
        let link = HybridKeyPair::generate();
        let id = log.id();
        let replace = |link: Option<&HybridPublicKey>| {
            let proof = add_key_proof(&key, &id, Power::Root, link).unwrap();
            vec![
                IdentityOp::add_key(
                    key.public_key(),
                    Algorithm::Root1,
                    Power::Root,
                    link,
                    Some(proof),
                    Some(next.recovery_key_pair().public_key()),
                ),
                IdentityOp::remove_key(root.fingerprint()),
            ]
        };
        let ops = replace(Some(link.public_key()));
        assert_eq!(ops[0].body(), &OpBody::Malformed);
        assert!(!appended_valid(&mut log, &root, ops));
        let st = log.state();
        assert_eq!(st.roots.keys().collect::<Vec<_>>(), [&root.fingerprint()]);
        assert_eq!(st.power(&key.fingerprint()), None);
        // without it, the same replacement stands
        assert!(appended_valid(&mut log, &root, replace(None)));
        assert_eq!(
            log.state().roots.keys().collect::<Vec<_>>(),
            [&key.fingerprint()]
        );
    }

    /// D137: a device's or admin's `add_key` that carries a recovery public
    /// key (field 6) is allowed to no key; without it, it is valid.
    #[test]
    fn a_device_added_with_a_recovery_key_is_no_key() {
        let (mut log, _d1, admin, _added, root) = a_key_with_a_last_entry();
        let extra = HybridKeyPair::generate();
        let pairs: [(Power, &dyn IdentitySigner); 2] =
            [(Power::Device, &admin.signing), (Power::Admin, &root)];
        for (power, by) in pairs {
            let d = DeviceKeys::generate();
            let req = d.request(&log.id(), power).unwrap();
            let add = |recovery: Option<&HybridPublicKey>| {
                IdentityOp::add_key(
                    &req.public,
                    Algorithm::MlDsa44,
                    power,
                    Some(&req.link_key),
                    Some(req.proof.clone()),
                    recovery,
                )
            };
            let op = add(Some(extra.public_key()));
            assert_eq!(op.body(), &OpBody::Malformed);
            assert!(!appended_valid(&mut log, by, vec![op]));
            assert_eq!(log.state().power(&d.key()), None);
            assert!(appended_valid(&mut log, by, vec![add(None)]));
            assert_eq!(log.state().power(&d.key()), Some(power));
        }
    }

    /// D136 (`identity.md#space-keys`): `add_space_key`, op 11, is read,
    /// not taken for an op nobody defined. An admin or root writes it, or
    /// the key it is for; a device may not write one for another key. It
    /// is alone in its entry, never beside the `add_key` of its device or
    /// any other op. Its fields have the types its row gives, or it is not
    /// that op.
    #[test]
    fn add_space_key_is_read_and_judged() {
        use cardinal_encoding::Record;
        let (mut log, _d1, admin, added, root) = a_key_with_a_last_entry();
        let one = *blake3::hash(b"cardinal draft space suite: 1").as_bytes();
        let op = |key: KeyId, b: u8| space_key_op(key, one, &[b; 32]);
        assert!(appended_valid(
            &mut log,
            &added.signing,
            vec![op(added.key(), 1)]
        ));
        assert!(appended_valid(
            &mut log,
            &admin.signing,
            vec![op(added.key(), 2)]
        ));
        assert!(appended_valid(&mut log, &root, vec![op(admin.key(), 3)]));
        assert!(!appended_valid(
            &mut log,
            &added.signing,
            vec![op(admin.key(), 4)]
        ));
        // alone in its entry
        let two = vec![op(admin.key(), 5), op(added.key(), 5)];
        assert!(!appended_valid(&mut log, &admin.signing, two));
        let other = DeviceKeys::generate();
        let req = other.request(&log.id(), Power::Device).unwrap();
        let with_add = vec![
            IdentityOp::add_key(
                &req.public,
                Algorithm::MlDsa44,
                Power::Device,
                Some(&req.link_key),
                Some(req.proof.clone()),
                None,
            ),
            op(other.key(), 6),
        ];
        assert!(!appended_valid(&mut log, &admin.signing, with_add));
        assert_eq!(log.state().power(&other.key()), None);
        // fields not of the types its row gives
        let bad = [
            Record::new()
                .with(0, 11u32)
                .with(1, vec![1u8; 31])
                .with(2, one)
                .with(3, vec![1u8; 32]),
            Record::new()
                .with(0, 11u32)
                .with(1, admin.key())
                .with(3, vec![1u8; 32]),
            Record::new()
                .with(0, 11u32)
                .with(1, admin.key())
                .with(2, one)
                .with(3, 7u32),
        ];
        for r in bad {
            let op = IdentityOp::from_record(r);
            assert_eq!(op.body(), &OpBody::Malformed);
            assert!(!appended_valid(&mut log, &admin.signing, vec![op]));
        }
    }

    /// D136 (`identity.md#space-keys`): a space key is kept with the log,
    /// in effect at a head where the entry listing it is valid and in the
    /// head's past and its key is in effect, removed with that key. One key
    /// has one space key for each suite: two different ones listed for it
    /// leave it none there, the same bytes twice are one. Space suite 1
    /// uses no space key and refuses none; a key of a suite this software
    /// does not read is kept too. Neither is used for anything.
    #[test]
    fn space_keys_are_kept_one_for_each_suite() {
        let (mut log, _d1, admin, added, root) = a_key_with_a_last_entry();
        let one = crate::suites::space_suite_1();
        let other = [7u8; 32];
        let before = log.heads()[0];
        let listed = log
            .append(
                &added.signing,
                vec![space_key_op(added.key(), one, &[1; 32])],
            )
            .unwrap()
            .id();
        let st = log.state();
        assert_eq!(
            st.space_key_at(&added.key(), &one, &listed),
            Some(&[1u8; 32][..])
        );
        assert_eq!(st.space_key_at(&added.key(), &one, &before), None);
        assert_eq!(st.space_key_at(&added.key(), &other, &listed), None);
        assert_eq!(st.space_key_at(&admin.key(), &one, &listed), None);
        // the same bytes again: one key
        let again = log
            .append(
                &admin.signing,
                vec![space_key_op(added.key(), one, &[1; 32])],
            )
            .unwrap()
            .id();
        assert_eq!(
            log.state().space_key_at(&added.key(), &one, &again),
            Some(&[1u8; 32][..])
        );
        // of a suite this software does not read: kept, and of any length
        let unread = log
            .append(
                &admin.signing,
                vec![space_key_op(admin.key(), other, &[2; 1312])],
            )
            .unwrap()
            .id();
        let st = log.state();
        assert_eq!(
            st.space_key_at(&admin.key(), &other, &unread),
            Some(&[2u8; 1312][..])
        );
        assert_eq!(
            st.space_key_at(&added.key(), &one, &unread),
            Some(&[1u8; 32][..])
        );
        assert_eq!(
            st.space_keys.len(),
            5,
            "every listing kept, the admin's two at creation among them: {:?}",
            st.space_keys
        );
        // a different one for the same key and suite: none from there on
        let twice = log
            .append(
                &admin.signing,
                vec![space_key_op(added.key(), one, &[3; 32])],
            )
            .unwrap()
            .id();
        let st = log.state();
        assert_eq!(st.space_key_at(&added.key(), &one, &twice), None);
        assert_eq!(
            st.space_key_at(&added.key(), &one, &unread),
            Some(&[1u8; 32][..])
        );
        // a root key, or a key not of this identity, has none
        let stranger = DeviceKeys::generate();
        let e = log
            .append(
                &admin.signing,
                vec![space_key_op(stranger.key(), one, &[4; 32])],
            )
            .unwrap()
            .id();
        assert!(log.state().is_valid(&e));
        assert_eq!(log.state().space_key_at(&stranger.key(), &one, &e), None);
        // removed with its key
        let gone = log
            .append(&root, vec![IdentityOp::remove_key(admin.key())])
            .unwrap()
            .id();
        let st = log.state();
        assert!(st.is_valid(&gone));
        assert_eq!(st.space_key_at(&admin.key(), &other, &gone), None);
        assert_eq!(
            st.space_key_at(&admin.key(), &other, &unread),
            Some(&[2u8; 1312][..])
        );
    }

    /// A `recover` that its new root did not sign is a decision nobody
    /// made. Anyone who can put an entry into a log could write one naming
    /// a device's key as the new root; read as giving that key power 3
    /// beside the 1 it has, the key would be `ambiguous` and nothing it
    /// signed would count. A recovery names a power only for the key that
    /// signed it (`model/rules.md`, `power0`).
    #[test]
    fn a_recovery_its_new_root_did_not_sign_takes_no_power() {
        let (mut log, _, admin, added, _) = a_key_with_a_last_entry();
        let stranger = RootKey::generate();
        let bys: [&dyn IdentitySigner; 2] = [&stranger, &admin.signing];
        for by in bys {
            let op = IdentityOp::recover(
                stranger.public_key(),
                &[],
                HybridKeyPair::generate().public_key(),
                log.id(),
                HybridKeyPair::generate().public_key(),
            );
            let e = EntryBuilder::new(log.id(), &[log.id()])
                .op(op)
                .sign(by)
                .unwrap();
            let e = IdentityEntry::decode(&e.encode()).unwrap();
            let _ = log.insert(e);
            let st = log.state();
            assert_eq!(st.power(&added.key()), Some(Power::Device));
            assert_eq!(st.power(&admin.key()), Some(Power::Admin));
        }
    }

    /// A `recover` naming `root`, under the genesis policy, signed by `by`,
    /// following `parents`.
    fn a_recovery(
        log: &IdentityLog,
        parents: &[EntryId],
        root: &[u8],
        by: &dyn IdentitySigner,
    ) -> IdentityEntry {
        let op = IdentityOp::recover(
            root,
            &[],
            HybridKeyPair::generate().public_key(),
            log.id(),
            HybridKeyPair::generate().public_key(),
        );
        let e = EntryBuilder::new(log.id(), parents)
            .op(op)
            .sign(by)
            .unwrap();
        // as it would arrive
        IdentityEntry::decode(&e.encode()).unwrap()
    }

    /// Anyone who may send a log can write an entry into it. One whose
    /// `recover` names a key it was not signed by is a decision nobody
    /// made, and kept it would name the key a root as well as a device,
    /// which no rule then lets count (`ambiguous`). It is refused before it
    /// is kept (`sync.md#fetching-objects`), and the key keeps its power.
    #[test]
    fn a_recovery_its_new_root_did_not_sign_is_refused() {
        let (mut log, _, admin, added, _) = a_key_with_a_last_entry();
        let stranger = RootKey::generate();
        let junk = a_recovery(
            &log,
            &[log.id()],
            RootKey::from_material(&[61; 80]).public_key(),
            &stranger,
        );
        assert!(matches!(
            log.insert(junk.clone()),
            Err(Error::NotAuthorized(_))
        ));
        assert!(log.get(&junk.id()).is_none());
        assert_eq!(log.state().power(&added.key()), Some(Power::Device));
        // not even by a key of the log
        let junk = a_recovery(
            &log,
            &log.heads(),
            RootKey::from_material(&[62; 80]).public_key(),
            &admin.signing,
        );
        assert!(matches!(log.insert(junk), Err(Error::NotAuthorized(_))));
        // nor alongside one that names its signer
        let both = EntryBuilder::new(log.id(), &[log.id()])
            .op(a_recovery(&log, &[log.id()], stranger.public_key(), &stranger).ops()[0].clone())
            .op(a_recovery(
                &log,
                &[log.id()],
                RootKey::from_material(&[61; 80]).public_key(),
                &stranger,
            )
            .ops()[0]
                .clone())
            .sign(&stranger)
            .unwrap();
        assert!(matches!(log.insert(both), Err(Error::NotAuthorized(_))));
        assert_eq!(log.state().power(&added.key()), Some(Power::Device));
    }

    /// An entry signed by a key nothing in the log names can never count,
    /// and is refused before it is kept: when it arrives with its parents
    /// here, or when the last of them comes, with what waits on it. A lone
    /// `recover` naming its signer is how a new root first appears, and is
    /// taken, as is what that root signs after it.
    #[test]
    fn an_entry_by_a_key_the_log_never_names_is_refused() {
        let (mut log, d1, _, _, _) = a_key_with_a_last_entry();
        let stranger = RootKey::generate();
        let junk = EntryBuilder::new(log.id(), &log.heads())
            .sign(&stranger)
            .unwrap();
        assert!(matches!(log.insert(junk), Err(Error::NotAuthorized(_))));

        // waiting for a parent, then refused when it comes
        let parent = EntryBuilder::new(log.id(), &log.heads())
            .sign(&d1.signing)
            .unwrap();
        let junk = EntryBuilder::new(log.id(), &[parent.id()])
            .sign(&stranger)
            .unwrap();
        let after = EntryBuilder::new(log.id(), &[junk.id()])
            .sign(&d1.signing)
            .unwrap();
        assert!(matches!(log.insert(junk.clone()), Ok(Inserted::Held(_))));
        assert!(matches!(log.insert(after.clone()), Ok(Inserted::Held(_))));
        assert_eq!(
            log.insert(parent.clone()),
            Ok(Inserted::Added(vec![parent.id()]))
        );
        assert!(!log.is_waiting(), "what waited on it is gone too");
        assert!(log.get(&junk.id()).is_none() && log.get(&after.id()).is_none());

        // a new root's first entry, and what it signs after it
        let root = RootKey::generate();
        let first = a_recovery(&log, &log.heads(), root.public_key(), &root);
        assert!(matches!(log.insert(first.clone()), Ok(Inserted::Added(_))));
        let next = EntryBuilder::new(log.id(), &[first.id()])
            .sign(&root)
            .unwrap();
        assert!(matches!(log.insert(next), Ok(Inserted::Added(_))));
    }

    /// D149: the signer is judged against the entry's causal past, not
    /// against everything placed. A key named only in a branch concurrent
    /// with the entry lets it through on no device, whichever branch came
    /// first; built on the entry that names it, the key signs as usual.
    #[test]
    fn a_key_named_only_in_a_concurrent_branch_lets_nothing_through() {
        let (log, d1, _, _, _) = a_key_with_a_last_entry();
        let before = log.heads();
        // branch A: a device is added; a new root's recovery
        let mut a = copy(&log);
        let enc = a.open_encryption_key(&d1).unwrap();
        let x = DeviceKeys::generate();
        let added = a
            .add_key(
                &d1.signing,
                &x.request(&a.id(), Power::Device).unwrap(),
                Some(&enc),
            )
            .unwrap();
        let root = RootKey::generate();
        let recovery = a_recovery(&log, &before, root.public_key(), &root);
        // branch B, concurrent with both: entries their keys signed
        let by_x = EntryBuilder::new(log.id(), &before)
            .sign(&x.signing)
            .unwrap();
        let by_root = EntryBuilder::new(log.id(), &before).sign(&root).unwrap();
        for a_first in [true, false] {
            let mut log = copy(&log);
            if a_first {
                log.insert(added.clone()).unwrap();
                log.insert(recovery.clone()).unwrap();
            }
            for e in [&by_x, &by_root] {
                assert!(
                    matches!(log.insert(e.clone()), Err(Error::NotAuthorized(_))),
                    "refused, A first: {a_first}"
                );
                assert!(log.get(&e.id()).is_none());
            }
            if !a_first {
                log.insert(added.clone()).unwrap();
                log.insert(recovery.clone()).unwrap();
            }
            // held for a parent of branch B, then refused when it comes
            let b = EntryBuilder::new(log.id(), &before)
                .sign(&d1.signing)
                .unwrap();
            let late = EntryBuilder::new(log.id(), &[b.id()])
                .sign(&x.signing)
                .unwrap();
            assert!(matches!(log.insert(late.clone()), Ok(Inserted::Held(_))));
            assert_eq!(log.insert(b.clone()), Ok(Inserted::Added(vec![b.id()])));
            assert!(log.get(&late.id()).is_none(), "A first: {a_first}");
            // after what names them, the keys sign
            let ok = EntryBuilder::new(log.id(), &[added.id(), b.id()])
                .sign(&x.signing)
                .unwrap();
            assert!(matches!(log.insert(ok), Ok(Inserted::Added(_))));
            let ok = EntryBuilder::new(log.id(), &[recovery.id()])
                .sign(&root)
                .unwrap();
            assert!(matches!(log.insert(ok), Ok(Inserted::Added(_))));
        }
    }

    /// Entries whose parents never come are held in memory only, and only
    /// so many bytes of them, the oldest let go first.
    #[test]
    fn what_waits_for_parents_is_bounded() {
        let (mut log, d1, _, _, _) = a_key_with_a_last_entry();
        let filler = vec![7u8; 60 << 10];
        let mut ids = Vec::new();
        for n in 0..(MAX_WAITING_BYTES / (60 << 10) + 8) as u64 {
            let e = EntryBuilder::new(log.id(), &[[n as u8; 32]])
                .extra_field(99, filler.clone())
                .sign(&d1.signing)
                .unwrap();
            ids.push(e.id());
            assert!(matches!(log.insert(e), Ok(Inserted::Held(_))));
        }
        let held = log.dag().held().count();
        assert!(held * (60 << 10) <= MAX_WAITING_BYTES, "{held} held");
        assert!(!log.dag().is_held(&ids[0]), "the oldest goes first");
        assert!(log.dag().is_held(ids.last().unwrap()));
    }

    #[test]
    fn a_retired_key_keeps_what_it_did() {
        let (mut log, _, admin, added, root) = a_key_with_a_last_entry();
        log.remove_key(&root, &admin.key()).unwrap();
        let st = log.state();
        assert_eq!(st.power(&admin.key()), None);
        assert_eq!(st.power(&added.key()), Some(Power::Device));
    }

    #[test]
    fn a_lost_key_keeps_nothing_no_other_key_built_on() {
        let (mut log, d1, admin, added, root) = a_key_with_a_last_entry();
        log.remove_lost_key(&root, &admin.key()).unwrap();
        let st = log.state();
        assert_eq!(st.power(&admin.key()), None);
        assert_eq!(st.power(&added.key()), None, "not built on");
        assert_eq!(st.power(&d1.key()), Some(Power::Admin));

        // The next entry names what was left out as a parent, which brings
        // nothing back: only a removal's own past is kept.
        let other = DeviceKeys::generate();
        log.add_key(
            &d1.signing,
            &other.request(&log.id(), Power::Device).unwrap(),
            None,
        )
        .unwrap();
        assert_eq!(log.state().power(&added.key()), None);
    }

    #[test]
    fn a_lost_key_keeps_what_another_key_built_on() {
        let (mut log, d1, admin, added, root) = a_key_with_a_last_entry();
        let other = DeviceKeys::generate();
        log.add_key(
            &d1.signing,
            &other.request(&log.id(), Power::Device).unwrap(),
            None,
        )
        .unwrap();
        log.remove_lost_key(&root, &admin.key()).unwrap();
        let st = log.state();
        assert_eq!(st.power(&admin.key()), None);
        assert_eq!(st.power(&added.key()), Some(Power::Device));
        assert_eq!(st.power(&other.key()), Some(Power::Device));
    }

    /// Confirmations that name what is not a decision, from anyone, cannot
    /// make the person's own entries wait: an attacker who may send
    /// entries under the person's label attaches A1 = confirm(P_x) and A2,
    /// and pushes junk J beside P_x, sorting before it, holding
    /// confirm(A2). Before, J waited on A2, A2 on A1, A1 on P_x, and P_x and
    /// everything after it were never placed.
    #[test]
    fn confirmations_of_anything_cannot_stall_a_log() {
        let d1 = DeviceKeys::generate();
        let Created {
            mut log,
            encryption,
            ..
        } = IdentityLog::create_with(phrase(5), &d1, HybridKeyPair::generate()).unwrap();
        let admin = DeviceKeys::generate();
        let parents = log.heads();
        let px = log
            .add_key(
                &d1.signing,
                &admin.request(&log.id(), Power::Admin).unwrap(),
                Some(&encryption),
            )
            .unwrap();
        assert_eq!(log.state().power(&admin.key()), Some(Power::Admin));
        // the attacker's own identity
        let a = DeviceKeys::generate();
        let Created { log: mut alog, .. } =
            IdentityLog::create_with(phrase(6), &a, HybridKeyPair::generate()).unwrap();
        let a1 = alog
            .append(
                &a.signing,
                vec![IdentityOp::confirm(px.id(), 1, [0; 32], None)],
            )
            .unwrap();
        let a2 = alog
            .append(&a.signing, vec![IdentityOp::endorse(a1.id(), 1, [0; 32])])
            .unwrap();
        // junk beside P_x, ground to sort before it, by a key of the log:
        // one the log never names is refused before it is kept
        let mut n = 0u64;
        let j = loop {
            n += 1;
            let j = EntryBuilder::new(log.id(), &parents)
                .op(IdentityOp::confirm(a2.id(), 1, [0; 32], None))
                .extra_field(99, n)
                .sign(&d1.signing)
                .unwrap();
            if j.id() < px.id() {
                break j;
            }
        };
        log.insert(j).unwrap();
        for e in alog.entries().cloned().collect::<Vec<_>>() {
            let _ = log.attach(e);
        }
        assert_eq!(log.state().power(&admin.key()), Some(Power::Admin));
        let together = evaluate_together(&[&log, &alog]);
        assert_eq!(together[0].power(&admin.key()), Some(Power::Admin));
    }

    /// `identity.md#the-identity-encryption-key`, "Checking": a key chain
    /// record or a wrap that is not the key it claims to be is found, is
    /// not taken as a key, and an admin's new key with a chain of every
    /// key it holds puts it right.
    #[test]
    fn a_seal_that_is_not_the_key_it_claims_is_found_and_put_right() {
        let d1 = DeviceKeys::generate();
        let Created {
            mut log,
            encryption: e0,
            ..
        } = IdentityLog::create_with(phrase(1), &d1, HybridKeyPair::generate()).unwrap();
        let held = log.open_keys(&d1);
        assert!(held.wrong.is_empty() && held.all_reached && !held.needs_repair());
        assert_eq!(held.keys.len(), 1);

        // a new key whose chain carries some other key, not e0
        let e1 = HybridKeyPair::generate();
        let stranger = HybridKeyPair::generate();
        let wrap = make_wrap(&e1, &d1.key(), d1.link.public_key(), &log.id());
        let bad_chain = seal(
            e1.public_key(),
            &stranger.secret_bytes()[..],
            &context(KEY_CHAIN_CONTEXT, &log.id()),
        );
        let bad = log
            .append(
                &d1.signing,
                vec![IdentityOp::set_encryption_key(
                    e1.public_key(),
                    &[wrap],
                    &[],
                    &[bad_chain],
                )],
            )
            .unwrap();
        let opened = log.open_encryption_key(&d1).unwrap();
        let fps = |ks: &[HybridKeyPair]| -> Vec<[u8; 32]> {
            ks.iter().map(|k| k.public_key().fingerprint()).collect()
        };
        // the stranger is not taken for an earlier key
        assert_eq!(
            fps(&log.key_chain(opened)),
            vec![e1.public_key().fingerprint()]
        );
        let held = log.open_keys(&d1);
        assert_eq!(held.wrong, vec![bad.id()]);
        // e0 is still held, from its own wrap, but not reached from e1
        assert_eq!(
            fps(&held.keys),
            vec![e1.public_key().fingerprint(), e0.public_key().fingerprint()]
        );
        assert!(!held.all_reached && held.needs_repair());

        // the repair chains every key held, and then all are reached
        let e2 = HybridKeyPair::generate();
        log.repair_encryption_key(&d1.signing, &e2, &held.keys)
            .unwrap();
        let held = log.open_keys(&d1);
        assert_eq!(held.wrong, vec![bad.id()]);
        assert!(held.all_reached && !held.needs_repair());
        let opened = log.open_encryption_key(&d1).unwrap();
        let mut chain = fps(&log.key_chain(opened));
        chain.sort();
        let mut want = fps(&[e2, e1, e0]);
        want.sort();
        assert_eq!(chain, want);

        // a wrap whose fingerprint names another key than it holds
        let e3 = HybridKeyPair::generate();
        let mut lying = make_wrap(&e3, &d1.key(), d1.link.public_key(), &log.id());
        lying.fingerprint = stranger.public_key().fingerprint();
        let lie = log
            .append(&d1.signing, vec![IdentityOp::wrap(&[lying])])
            .unwrap();
        let held = log.open_keys(&d1);
        assert!(held.wrong.contains(&lie.id()));
        assert!(!fps(&held.keys).contains(&e3.public_key().fingerprint()));
        assert!(!fps(&held.keys).contains(&stranger.public_key().fingerprint()));
    }

    /// D172: a key chain carries a record for every tip, the loser of a
    /// concurrent change included, so a new device holding only the newest
    /// key opens what was sealed to the loser.
    #[test]
    fn the_key_chain_carries_every_tip() {
        let d1 = DeviceKeys::generate();
        let Created {
            mut log,
            encryption: e0,
            ..
        } = IdentityLog::create_with(phrase(1), &d1, HybridKeyPair::generate()).unwrap();
        let d2 = DeviceKeys::generate();
        log.add_key(
            &d1.signing,
            &d2.request(&log.id(), Power::Admin).unwrap(),
            Some(&e0),
        )
        .unwrap();
        // the two admins change the key at once
        let mut other = IdentityLog::from_genesis(log.get(&log.id()).unwrap().clone()).unwrap();
        for id in log.dag.log_order().to_vec() {
            let _ = other.insert_any(log.get(&id).unwrap().clone());
        }
        let e1 = HybridKeyPair::generate();
        let e2 = HybridKeyPair::generate();
        let a = log
            .set_encryption_key(&d1.signing, &e1, std::slice::from_ref(&e0))
            .unwrap();
        let b = other
            .set_encryption_key(&d2.signing, &e2, std::slice::from_ref(&e0))
            .unwrap();
        log.insert_any(b).unwrap();
        other.insert_any(a).unwrap();
        let fp = |k: &HybridKeyPair| k.public_key().fingerprint();
        let mut tips: Vec<_> = log.key_tips().iter().map(|k| k.fingerprint()).collect();
        tips.sort();
        let mut both = vec![fp(&e1), fp(&e2)];
        both.sort();
        assert_eq!(tips, both);
        // the next key chains both, whichever won
        let e3 = HybridKeyPair::generate();
        let copy = |k: &HybridKeyPair| HybridKeyPair::from_secret_bytes(&k.secret_bytes());
        let held = vec![copy(&e1), copy(&e2), copy(&e0)];
        let c = log.set_encryption_key(&d1.signing, &e3, &held).unwrap();
        let OpBody::SetEncryptionKey { key_chain, .. } = c.ops()[0].body() else {
            panic!("a set_encryption_key");
        };
        assert_eq!(key_chain.len(), 2);
        let mut reached: Vec<_> = log.key_chain(e3).iter().map(fp).collect();
        reached.sort();
        for k in [&e1, &e2, &e0] {
            assert!(reached.contains(&fp(k)));
        }
        assert_eq!(log.key_tips().len(), 1);
    }

    #[test]
    fn create_add_remove_rotate() {
        let d1 = DeviceKeys::generate();
        let Created {
            mut log,
            phrase,
            encryption,
        } = IdentityLog::create_with(phrase(1), &d1, HybridKeyPair::generate()).unwrap();
        let st = log.state();
        assert!(!st.frozen && !st.contested);
        assert_eq!(
            st.valid.len(),
            3,
            "the genesis, and a space key of each suite listed (D187)"
        );
        assert_eq!(st.power(&d1.key()), Some(Power::Admin));
        assert_eq!(st.roots.len(), 1);
        assert_eq!(
            st.encryption_key.as_ref().unwrap().public,
            *encryption.public_key()
        );
        assert_eq!(
            log.open_encryption_key(&d1).unwrap().public_key(),
            encryption.public_key()
        );
        assert_eq!(
            log.open_with_phrase(&phrase).unwrap().public_key(),
            encryption.public_key()
        );

        // add a device, wrapping the key for it
        let d2 = DeviceKeys::generate();
        let e = log
            .add_key(
                &d1.signing,
                &d2.request(&log.id(), Power::Device).unwrap(),
                Some(&encryption),
            )
            .unwrap();
        let st = log.state();
        assert!(st.is_valid(&e.id()));
        assert_eq!(st.power(&d2.key()), Some(Power::Device));
        assert!(st.is_effective_at(&d2.key(), &e.id()));
        assert!(!st.is_effective_at(&d2.key(), &log.id()));
        assert_eq!(
            log.open_encryption_key(&d2).unwrap().public_key(),
            encryption.public_key()
        );
        // a device cannot add or remove
        let d3 = DeviceKeys::generate();
        assert!(log
            .add_key(
                &d2.signing,
                &d3.request(&log.id(), Power::Device).unwrap(),
                None
            )
            .is_err());
        // a proof for another identity is refused
        assert!(log
            .add_key(
                &d1.signing,
                &d3.request(&[9; 32], Power::Device).unwrap(),
                None
            )
            .is_err());

        // remove it and rotate the encryption key
        let rm = log.remove_key(&d1.signing, &d2.key()).unwrap();
        let st = log.state();
        assert!(st.is_valid(&rm.id()));
        assert_eq!(st.power(&d2.key()), None);
        assert!(st.is_removed(&d2.key()));
        let new = HybridKeyPair::generate();
        log.set_encryption_key(&d1.signing, &new, std::slice::from_ref(&encryption))
            .unwrap();
        let st = log.state();
        assert_eq!(
            st.encryption_key.as_ref().unwrap().public,
            *new.public_key()
        );
        assert!(log.open_encryption_key(&d2).is_err());
        let opened = log.open_encryption_key(&d1).unwrap();
        let chain = log.key_chain(opened);
        assert_eq!(chain.len(), 2);
        assert_eq!(chain[1].public_key(), encryption.public_key());
        assert_eq!(
            log.open_with_phrase(&phrase).unwrap().public_key(),
            new.public_key()
        );

        // round trip through bytes into a fresh log
        let mut copy = IdentityLog::from_genesis(
            IdentityEntry::decode(&log.get(&log.id()).unwrap().encode()).unwrap(),
        )
        .unwrap();
        let mut entries: Vec<Vec<u8>> = log.entries().map(|e| e.encode()).collect();
        entries.reverse(); // out of order: held until parents arrive
        for b in &entries {
            copy.insert_bytes(b).unwrap();
        }
        assert_eq!(*copy.state(), *log.state());
    }

    #[test]
    fn bad_proof_makes_entry_invalid() {
        let d1 = DeviceKeys::generate();
        let Created { mut log, .. } =
            IdentityLog::create_with(phrase(2), &d1, HybridKeyPair::generate()).unwrap();
        let d2 = DeviceKeys::generate();
        let mut req = d2.request(&log.id(), Power::Admin).unwrap();
        req.power = Power::Device; // consent was for another power
        let e = log
            .append(
                &d1.signing,
                vec![IdentityOp::add_key(
                    &req.public,
                    Algorithm::MlDsa44,
                    req.power,
                    Some(&req.link_key),
                    Some(req.proof.clone()),
                    None,
                )],
            )
            .unwrap();
        let st = log.state();
        assert!(!st.is_valid(&e.id()));
        assert_eq!(st.power(&d2.key()), None);
    }

    /// An ML-KEM public key that fails the FIPS 203 input check (a
    /// coefficient not below q) makes the op that carries it malformed, and
    /// its entry invalid, whatever else is right in it: in an `add_key`'s
    /// link key, whose proof is over exactly those bytes, and as the new key
    /// of a `set_encryption_key`. The entry stays in the graph.
    #[test]
    fn a_malformed_ml_kem_key_makes_its_entry_invalid() {
        use cardinal_encoding::Record;
        let d1 = DeviceKeys::generate();
        let Created { mut log, .. } =
            IdentityLog::create_with(phrase(6), &d1, HybridKeyPair::generate()).unwrap();
        let d2 = DeviceKeys::generate();
        let good = d2.request(&log.id(), Power::Device).unwrap();
        let bad = |good: &HybridPublicKey| {
            Record::new()
                .with(1, *good.x25519())
                .with(2, vec![0xffu8; cardinal_crypto::kem::PUBLIC_KEY_LEN])
        };
        let link = bad(&good.link_key);
        assert!(HybridPublicKey::from_record(&link).is_err());
        let id = log.id();
        let add = |link: Record| {
            let mut m = crate::entry::add_key_proof_message(&id, &d2.key(), 1, None);
            m.extend(link.encode());
            let proof = d2.signing.sign(ADD_KEY_CONTEXT, &m).unwrap();
            IdentityOp::from_record(
                Record::new()
                    .with(0, 1u32)
                    .with(1, d2.signing.public_key().to_vec())
                    .with(2, 1u64)
                    .with(3, link)
                    .with(5, proof)
                    .with(7, Algorithm::MlDsa44.id()),
            )
        };
        let op = add(link);
        assert_eq!(op.body(), &OpBody::Malformed);
        let e = log.append(&d1.signing, vec![op]).unwrap();
        let st = log.state();
        assert!(!st.is_valid(&e.id()));
        assert_eq!(st.power(&d2.key()), None);
        assert!(log.entries().any(|x| x.id() == e.id()), "kept in the graph");
        // the same op with the key as it should be is valid
        let op = add(good.link_key.to_record());
        assert!(matches!(op.body(), OpBody::AddKey { .. }));
        let e = log.append(&d1.signing, vec![op]).unwrap();
        assert!(log.state().is_valid(&e.id()));
        assert_eq!(log.state().power(&d2.key()), Some(Power::Device));
        // a new encryption key that fails the check
        let fresh = HybridKeyPair::generate();
        let sek =
            IdentityOp::from_record(Record::new().with(0, 3u32).with(1, bad(fresh.public_key())));
        assert_eq!(sek.body(), &OpBody::Malformed);
        let e = log.append(&d1.signing, vec![sek]).unwrap();
        assert!(!log.state().is_valid(&e.id()));
    }

    /// D112 (`evolution.md#a-base-a-device-does-not-know`): a log that
    /// names a base this software does not know, in its genesis or in a
    /// valid `set_protocol`, is not checked: nothing of it is relied on,
    /// from the start. One a device key writes is invalid, and changes
    /// nothing.
    #[test]
    fn a_base_this_software_does_not_know() {
        let d1 = DeviceKeys::generate();
        let unknown = Protocol { base: [9; 32] };
        let Created { mut log, .. } =
            IdentityLog::create_with(phrase(11), &d1, HybridKeyPair::generate()).unwrap();
        assert_eq!(
            log.get(&log.id()).unwrap().protocol(),
            Some(&Protocol::draft())
        );
        let st = log.state();
        assert_eq!(st.unknown_base, None);
        assert_eq!(st.power(&d1.key()), Some(Power::Admin));
        assert!(st.encryption_key.is_some());
        // the draft base, named again, changes nothing
        let same = log
            .append(
                &d1.signing,
                vec![IdentityOp::set_protocol(&Protocol::draft())],
            )
            .unwrap();
        assert!(log.state().is_valid(&same.id()));
        assert_eq!(log.state().unknown_base, None);
        // a device key may not move it
        let device = DeviceKeys::generate();
        log.add_key(
            &d1.signing,
            &device.request(&log.id(), Power::Device).unwrap(),
            None,
        )
        .unwrap();
        let by_device = log
            .append(&device.signing, vec![IdentityOp::set_protocol(&unknown)])
            .unwrap();
        let st = log.state();
        assert!(!st.is_valid(&by_device.id()));
        assert_eq!(st.unknown_base, None);
        assert_eq!(st.power(&device.key()), Some(Power::Device));
        // an admin key moves it to a base this software does not know:
        // nothing of the log is relied on, not even what came before
        let moved = log
            .append(&d1.signing, vec![IdentityOp::set_protocol(&unknown)])
            .unwrap();
        let st = log.state();
        assert_eq!(st.unknown_base, Some([9; 32]));
        assert!(st.valid.is_empty() && !st.is_valid(&moved.id()));
        assert!(st.keys.is_empty() && st.roots.is_empty());
        assert!(st.encryption_key.is_none());
        assert!(!st.is_effective_at(&d1.key(), &log.id()));
        assert!(log.entries().any(|e| e.id() == moved.id()), "held");
        // a genesis that names it
        let Created { log, .. } =
            IdentityLog::create_speaking(phrase(12), &d1, HybridKeyPair::generate(), unknown)
                .unwrap();
        let st = log.state();
        assert_eq!(st.unknown_base, Some([9; 32]));
        assert_eq!(st.power(&d1.key()), None);
    }

    /// D152 (`evolution.md#declaring-what-you-speak`): two `set_protocol`s,
    /// neither in the other's causal past, naming different bases leave the
    /// base unknown, and the whole log is held unjudged, what came before
    /// them included. One whose causal past holds both settles it, and a
    /// device that knows every base named judges the whole log again. This
    /// software knows one base, so a second known one stands in (on this
    /// test's thread alone).
    #[test]
    fn two_bases_at_once_hold_the_whole_log_until_settled() {
        let other = [7u8; 32];
        crate::entry::ALSO_KNOWN.with(|k| k.set(Some(other)));
        let d1 = DeviceKeys::generate();
        let Created { mut log, .. } =
            IdentityLog::create_with(phrase(16), &d1, HybridKeyPair::generate()).unwrap();
        let g = log.id();
        let phone = DeviceKeys::generate();
        let added = log
            .add_key(
                &d1.signing,
                &phone.request(&g, Power::Device).unwrap(),
                None,
            )
            .unwrap();
        let set = |parents: &[EntryId], base: [u8; 32]| {
            EntryBuilder::new(g, parents)
                .op(IdentityOp::set_protocol(&Protocol { base }))
                .sign(&d1.signing)
                .unwrap()
        };
        // one alone, naming the other base: judged as before
        let to_other = set(&[added.id()], other);
        log.insert(to_other.clone()).unwrap();
        let st = log.state();
        assert!(st.is_valid(&to_other.id()) && !st.base_undecided);
        // a second, not knowing the first, naming this base: undecided
        let to_this = set(&[added.id()], [0; 32]);
        log.insert(to_this.clone()).unwrap();
        let st = log.state();
        assert!(st.base_undecided && st.held_unjudged());
        assert_eq!(st.unknown_base, None, "both bases are known here");
        assert!(st.valid.is_empty(), "nothing relied on, before them either");
        assert!(st.keys.is_empty() && st.roots.is_empty());
        assert!(st.encryption_key.is_none());
        // an entry after both that names no base settles nothing
        let after = log
            .append(&d1.signing, vec![IdentityOp::wrap(&[])])
            .unwrap();
        assert!(log.state().base_undecided);
        // one whose causal past holds both, naming one base: settled, and
        // the whole log judged again from its genesis
        let settles = set(&[to_other.id(), to_this.id(), after.id()], other);
        log.insert(settles.clone()).unwrap();
        let st = log.state();
        assert!(!st.base_undecided && !st.held_unjudged());
        for e in [&added, &to_other, &to_this, &settles] {
            assert!(st.is_valid(&e.id()));
        }
        assert_eq!(st.power(&phone.key()), Some(Power::Device));
        assert!(st.encryption_key.is_some());
        // a device that does not know the base the settled log names (here,
        // with the stand-in gone) holds it still: it names an unknown base
        crate::entry::ALSO_KNOWN.with(|k| k.set(None));
        let st = log.evaluate(&[]);
        assert_eq!(st.unknown_base, Some(other));
        assert!(st.valid.is_empty());
    }

    /// D136, amended 2026-12-09, and D153
    /// (`evolution.md#declaring-what-you-speak`): an identity has no space
    /// suite, since suites are proper to spaces. Under this base a protocol
    /// record with field 3 is malformed: a genesis that carries one is
    /// rejected, and a `set_protocol` that carries one is an op not written
    /// as its table says, allowed to no key (`identity.md#operations`), so
    /// its entry is invalid. That is this base's rule: a record naming a
    /// base this software does not know is held unjudged, its field 3
    /// unread, in a genesis or a `set_protocol` alike.
    #[test]
    fn an_identity_protocol_record_naming_a_suite_is_malformed() {
        use cardinal_encoding::{Record, SignedObject};
        let suite = *blake3::hash(b"cardinal draft space suite: 1").as_bytes();
        let with_suite = |base: [u8; 32]| Record::new().with(1, base).with(3, suite);
        // a genesis of this base
        let root = RootKey::from_material(&[4; 80]);
        let genesis = |base: [u8; 32]| {
            let rec = EntryBuilder::genesis(Protocol::draft())
                .record()
                .with(5, with_suite(base));
            let mut obj = SignedObject::new(rec);
            cardinal_crypto::sign_identity_object(&mut obj, &root).unwrap();
            IdentityEntry::decode(&obj.encode())
        };
        assert_eq!(
            genesis([0; 32]),
            Err(Error::Malformed(
                "an identity's protocol record names no suite"
            ))
        );
        // one of a base this software does not know: held, field 3 unread
        let held = genesis([9; 32]).expect("held unjudged");
        assert!(held.is_unjudged());
        assert_eq!(held.protocol(), Some(&Protocol { base: [9; 32] }));
        let log = IdentityLog::from_genesis(held).unwrap();
        assert_eq!(log.state().unknown_base, Some([9; 32]));
        // without it, the same genesis is read
        let mut obj = SignedObject::new(EntryBuilder::genesis(Protocol::draft()).record());
        cardinal_crypto::sign_identity_object(&mut obj, &root).unwrap();
        assert!(IdentityEntry::decode(&obj.encode()).is_ok());
        // a set_protocol: malformed, and its entry invalid, by an admin key
        let d1 = DeviceKeys::generate();
        let Created { mut log, .. } =
            IdentityLog::create_with(phrase(13), &d1, HybridKeyPair::generate()).unwrap();
        let op = IdentityOp::from_record(Record::new().with(0, 10u32).with(1, with_suite([0; 32])));
        assert_eq!(op.body(), &OpBody::Malformed);
        let e = log.append(&d1.signing, vec![op]).unwrap();
        let back = IdentityEntry::decode(&e.encode()).unwrap();
        assert_eq!(back.ops()[0].body(), &OpBody::Malformed);
        assert!(!log.state().is_valid(&e.id()));
        assert_eq!(log.state().unknown_base, None);
        // and the draft base named without it counts
        let fine = log
            .append(
                &d1.signing,
                vec![IdentityOp::set_protocol(&Protocol::draft())],
            )
            .unwrap();
        assert!(log.state().is_valid(&fine.id()));
        // a set_protocol naming a base this software does not know, with a
        // field 3: read as naming that base, so the whole log is held
        let written = Record::new().with(0, 10u32).with(1, with_suite([9; 32]));
        let op = IdentityOp::from_record(written.clone());
        assert_eq!(
            op.body(),
            &OpBody::SetProtocol {
                protocol: Protocol { base: [9; 32] }
            }
        );
        let e = log.append(&d1.signing, vec![op]).unwrap();
        let back = IdentityEntry::decode(&e.encode()).unwrap();
        assert_eq!(back.ops()[0].record(), &written, "kept as signed");
        let st = log.state();
        assert_eq!(st.unknown_base, Some([9; 32]));
        assert!(st.valid.is_empty() && st.keys.is_empty());
    }

    /// D131 (`evolution.md#what-every-base-keeps`): of a log held
    /// unjudged a device reads the frame every base keeps, and nothing
    /// else: of the genesis its kind, that field 1 is absent, and its
    /// protocol record; of each later entry its kind, field 1 and field 2,
    /// whatever its signature records hold. A later entry that would be
    /// malformed to this base, or a well-formed one of suite 1, is kept
    /// unjudged, its ops unread; one whose frame is broken is malformed.
    #[test]
    fn a_held_log_is_read_by_its_frame_alone() {
        use cardinal_encoding::{Record, SignedObject, Value};
        let held_genesis = Record::new()
            .with(0, 2u32)
            // what a base this software does not know might write
            .with(3, "not a list of ops")
            .with(4, 7u32)
            .with(5, Record::new().with(1, [9u8; 32]))
            .with(9, "more");
        let other = |body: Record| {
            let sig = Record::new()
                .with(1, vec![5u8; 1312])
                .with(2, vec![6u8; 2420]);
            Record::new()
                .with(0, 1u32)
                .with(1, body.encode())
                .with(2, vec![Value::from(sig)])
                .encode()
        };
        let g = IdentityEntry::decode(&other(held_genesis)).unwrap();
        assert!(g.is_unjudged());
        let mut log = IdentityLog::from_genesis(g).unwrap();
        let id = log.id();
        let frame = |parents: &[EntryId]| {
            Record::new()
                .with(0, 2u32)
                .with(1, id)
                .with(2, Value::list(parents.iter().map(|p| Value::from(*p))))
        };
        // suite 1, well formed, with ops: kept, its ops unread
        let k = RootKey::from_material(&[3; 80]);
        let mut obj = SignedObject::new(
            frame(&[id]).with(
                3,
                Value::list([IdentityOp::set_protocol(&Protocol::draft())
                    .record()
                    .clone()]),
            ),
        );
        cardinal_crypto::sign_identity_object(&mut obj, &k).unwrap();
        let e = log.decode_entry(&obj.encode()).unwrap();
        assert!(e.is_unjudged() && e.ops().is_empty());
        let first = e.id();
        assert!(matches!(log.insert(e), Ok(Inserted::Added(_))));
        // malformed to this base (field 4 reserved, ops not a list, field 5
        // after the genesis), another suite: kept
        let odd = frame(&[first])
            .with(3, 5u32)
            .with(4, true)
            .with(5, Record::new().with(1, [0u8; 32]));
        let e = log.decode_entry(&other(odd)).unwrap();
        assert!(e.is_unjudged());
        assert!(matches!(log.insert(e), Ok(Inserted::Added(_))));
        assert_eq!(log.len(), 3);
        assert_eq!(log.state().unknown_base, Some([9; 32]));
        assert!(log.state().valid.is_empty());
        // a broken frame: malformed
        for broken in [
            frame(&[]),
            Record::new()
                .with(0, 2u32)
                .with(1, [1u8; 31])
                .with(2, Value::list([Value::from(id)])),
            frame(&[id]).with(0, 4u32),
            Record::new().with(0, 2u32).with(1, id).with(2, "parents"),
        ] {
            assert!(log.decode_entry(&other(broken)).is_err());
        }
    }

    /// The id rule is the base's and outlives every suite
    /// (`identity.md`): an identity id is the id of its genesis,
    /// `BLAKE3({1: body, 2: keys})`, over the keys' bytes whatever their
    /// length. A genesis held unjudged with keys of another length (D118)
    /// is known by that id, and its log is.
    #[test]
    fn the_id_rule_holds_over_keys_of_any_length() {
        use cardinal_encoding::{Record, Value};
        let id_of = |body: &[u8], keys: &[&[u8]]| {
            let keys = Value::list(keys.iter().map(|k| Value::from(k.to_vec())));
            blake3::hash(&Record::new().with(1, body.to_vec()).with(2, keys).encode()).into()
        };
        let body = Record::new()
            .with(0, 2u32)
            .with(5, Record::new().with(1, [9u8; 32]))
            .encode();
        for (key_len, sig_len) in [(1312, 2420), (33, 64), (32, 65), (2592, 4627)] {
            let key = vec![5u8; key_len];
            let sig = Record::new()
                .with(1, key.clone())
                .with(2, vec![6u8; sig_len]);
            let bytes = Record::new()
                .with(0, 1u32)
                .with(1, body.clone())
                .with(2, vec![Value::from(sig)])
                .encode();
            let g = IdentityEntry::decode(&bytes).unwrap();
            assert!(g.is_unjudged(), "{key_len}");
            let want: [u8; 32] = id_of(&body, &[&key]);
            assert_eq!(g.id(), want, "{key_len}");
            assert_eq!(g.identity(), want, "{key_len}");
            let log = IdentityLog::from_genesis(g).unwrap();
            assert_eq!(log.id(), want, "{key_len}");
        }
        // and suite 1's keys, by the same rule
        let d1 = DeviceKeys::generate();
        let Created { log, .. } =
            IdentityLog::create_with(phrase(15), &d1, HybridKeyPair::generate()).unwrap();
        let g = log.get(&log.id()).unwrap();
        let key = phrase(15).root_signing_key().fingerprint();
        assert_eq!(log.id(), id_of(g.signed().body(), &[&key[..]]));
    }

    /// No genesis is implicit (`evolution.md#declaring-what-you-speak`):
    /// one with no protocol record is malformed, signed by suite 1 or not,
    /// and no log begins with it. Every genesis written here names one.
    #[test]
    fn a_genesis_with_no_protocol_record_is_malformed() {
        use cardinal_encoding::{Record, SignedObject, Value};
        let d1 = DeviceKeys::generate();
        let Created { log, .. } =
            IdentityLog::create_with(phrase(14), &d1, HybridKeyPair::generate()).unwrap();
        let g = log.get(&log.id()).unwrap();
        assert_eq!(g.protocol(), Some(&Protocol::draft()));
        assert!(IdentityEntry::decode(&g.encode()).is_ok());
        // the same genesis without its record, signed again by its root
        let mut obj = SignedObject::new(g.record().without(&[5]));
        cardinal_crypto::sign_identity_object(&mut obj, &phrase(14).root_signing_key()).unwrap();
        let bare = obj.encode();
        assert!(matches!(
            IdentityEntry::decode(&bare),
            Err(Error::Malformed("a genesis names its protocol"))
        ));
        assert!(IdentityEntry::from_signed(obj).is_err());
        // nor is one of another suite held unjudged without one
        let sig = Record::new()
            .with(1, vec![5u8; 1312])
            .with(2, vec![6u8; 2420]);
        let other = Record::new()
            .with(0, 1u32)
            .with(1, Record::new().with(0, 2u32).encode())
            .with(2, vec![Value::from(sig)])
            .encode();
        assert!(IdentityEntry::decode(&other).is_err());
        // a later entry carries none, and is read as it was
        let mut log = log;
        let e = log
            .append(
                &d1.signing,
                vec![IdentityOp::set_protocol(&Protocol::draft())],
            )
            .unwrap();
        assert_eq!(e.protocol(), None);
        assert!(IdentityEntry::decode(&e.encode()).is_ok());
    }

    /// D118 (`evolution.md#a-base-a-device-does-not-know`): a genesis that
    /// names a base this software does not know is held unjudged, whatever
    /// its signature records hold; the log it begins is held, entries of
    /// another suite and all, and nothing of it is relied on. A log of a
    /// base this software knows takes no entry of another suite, and a
    /// genesis naming the zero base with one is malformed.
    #[test]
    fn a_genesis_of_an_unknown_base_is_held_whatever_its_signatures_hold() {
        use cardinal_encoding::{Record, Value};
        let other_suite = |body: Vec<u8>| {
            let sig = Record::new()
                .with(1, vec![5u8; 1312])
                .with(2, vec![6u8; 2420]);
            Record::new()
                .with(0, 1u32)
                .with(1, body)
                .with(2, vec![Value::from(sig)])
                .encode()
        };
        let genesis_body = |base: [u8; 32]| {
            Record::new()
                .with(0, 2u32)
                // an op of a base this software does not read
                .with(
                    3,
                    vec![Value::from(Record::new().with(0, 99u32).with(7, "x"))],
                )
                .with(5, Record::new().with(1, base))
                .encode()
        };
        let bytes = other_suite(genesis_body([9; 32]));
        let g = IdentityEntry::decode(&bytes).unwrap();
        assert!(g.is_unjudged() && g.is_genesis());
        assert_eq!(g.encode(), bytes);
        assert_eq!(g.protocol(), Some(&Protocol { base: [9; 32] }));
        let mut log = IdentityLog::from_genesis(g).unwrap();
        assert!(log.is_held());
        let st = log.state();
        assert_eq!(st.unknown_base, Some([9; 32]));
        assert!(st.valid.is_empty() && st.keys.is_empty() && st.roots.is_empty());
        // another entry of it, of the same suite, waits with it
        let next = other_suite(
            Record::new()
                .with(0, 2u32)
                .with(1, log.id())
                .with(2, vec![Value::from(log.id())])
                .encode(),
        );
        assert!(IdentityEntry::decode(&next).is_err());
        assert!(matches!(log.insert_bytes(&next), Ok(Inserted::Added(_))));
        assert_eq!(log.len(), 2);
        assert_eq!(log.state().unknown_base, Some([9; 32]));
        // suite 1's lengths, a signature that does not verify: held too
        let sig = Record::new().with(1, [5u8; 32]).with(2, [6u8; 64]);
        let plain = Record::new()
            .with(0, 1u32)
            .with(1, genesis_body([8; 32]))
            .with(2, vec![Value::from(sig)])
            .encode();
        let g = IdentityEntry::decode(&plain).unwrap();
        assert!(g.is_unjudged());
        assert_eq!(
            IdentityLog::from_genesis(g).unwrap().state().unknown_base,
            Some([8; 32])
        );
        // the zero base with another suite's lengths: malformed
        assert!(IdentityEntry::decode(&other_suite(genesis_body([0; 32]))).is_err());
        // and a log of a base this software knows takes no such entry
        let d1 = DeviceKeys::generate();
        let Created { log: mut known, .. } =
            IdentityLog::create_with(phrase(13), &d1, HybridKeyPair::generate()).unwrap();
        let foreign = other_suite(
            Record::new()
                .with(0, 2u32)
                .with(1, known.id())
                .with(2, vec![Value::from(known.id())])
                .encode(),
        );
        assert!(!known.is_held());
        assert!(known.insert_bytes(&foreign).is_err());
        let unjudged = IdentityEntry::decode_unjudged(&foreign).unwrap();
        assert!(known.insert(unjudged).is_err());
        assert_eq!(
            known.len(),
            3,
            "its genesis and its space keys of both suites"
        );
    }

    /// D104 (`evolution.md#anything-new-is-named-by-hash`): there are no
    /// extensions. An op whose key 0 is 32 bytes is an op nobody defined,
    /// allowed to no key, before or after any protocol record; the record
    /// names a base and nothing more, and only admin and root keys write
    /// `set_protocol`. A record written before, with field 2, reads as its
    /// base.
    #[test]
    fn there_are_no_extension_ops() {
        use cardinal_encoding::Record;
        let d1 = DeviceKeys::generate();
        let Created { mut log, .. } =
            IdentityLog::create_with(phrase(8), &d1, HybridKeyPair::generate()).unwrap();
        let device = DeviceKeys::generate();
        log.add_key(
            &d1.signing,
            &device.request(&log.id(), Power::Device).unwrap(),
            None,
        )
        .unwrap();
        let ext = IdentityOp::from_record(Record::new().with(0, [0x11u8; 32]).with(1, 7u64));
        assert_eq!(ext.body(), &OpBody::Malformed);
        let e = log.append(&d1.signing, vec![ext.clone()]).unwrap();
        assert!(!log.state().is_valid(&e.id()));
        let old = Record::new().with(1, [0u8; 32]).with(
            2,
            cardinal_encoding::Value::list([cardinal_encoding::Value::Record(
                Record::new().with(1, [0x11u8; 32]).with(2, true),
            )]),
        );
        let p = Protocol::from_record(&old).unwrap();
        assert_eq!(p, Protocol::draft());
        assert_eq!(p.to_record(), Record::new().with(1, [0u8; 32]));
        let by_device = log
            .append(&device.signing, vec![IdentityOp::set_protocol(&p)])
            .unwrap();
        assert!(!log.state().is_valid(&by_device.id()));
        let declared = log
            .append(&d1.signing, vec![IdentityOp::set_protocol(&p)])
            .unwrap();
        assert!(log.state().is_valid(&declared.id()));
        for key in [&d1.signing, &device.signing] {
            let e = log.append(key, vec![ext.clone()]).unwrap();
            assert!(!log.state().is_valid(&e.id()));
        }
    }

    /// `identity.md#roots`, `#recovery-phrase`: a root replaces itself
    /// with a new phrase's root, whose recovery key comes with it, and
    /// `replacement_of` finds the entry that did it.
    #[test]
    fn a_root_replaces_itself_with_a_new_phrase() {
        let d1 = DeviceKeys::generate();
        let old = phrase(30);
        let root = old.root_signing_key();
        let Created { mut log, .. } =
            IdentityLog::create_with(old, &d1, HybridKeyPair::generate()).unwrap();
        assert_eq!(log.replacement_of(&root.fingerprint()), None);
        let new = phrase(31);
        let e = log.replace_root(&root, &new, None).unwrap();
        let st = log.state();
        assert!(st.is_valid(&e.id()));
        let key = new.root_signing_key().fingerprint();
        assert_eq!(st.roots.keys().collect::<Vec<_>>(), [&key]);
        let rk = new.recovery_key_pair();
        assert_eq!(st.roots[&key].recovery_key.as_ref(), Some(rk.public_key()));
        assert_eq!(log.replacement_of(&root.fingerprint()), Some(e.id()));
        assert!(!st.contested && !st.frozen);
        // The old root is no longer one to replace.
        assert!(log.replace_root(&root, &phrase(32), None).is_err());
    }

    /// `identity.md#contested-identities`, "Answering a theft": the person
    /// answers a replacement that was not theirs with one of their own
    /// whose parents do not descend from it. Without guardians the
    /// identity is then frozen.
    #[test]
    fn a_theft_is_answered_apart_from_the_hostile_entry() {
        let d1 = DeviceKeys::generate();
        let old = phrase(33);
        let root = old.root_signing_key();
        let Created { mut log, .. } =
            IdentityLog::create_with(old, &d1, HybridKeyPair::generate()).unwrap();
        // The thief, who has the words, replaces the root, then adds to it.
        let theirs = log.replace_root(&root, &phrase(34), None).unwrap();
        let after = log
            .append(&d1.signing, vec![IdentityOp::wrap(&[])])
            .unwrap();
        assert_eq!(log.replacement_of(&root.fingerprint()), Some(theirs.id()));
        let mine = log
            .replace_root(&root, &phrase(35), Some(&theirs.id()))
            .unwrap();
        assert!(!log.dag().is_ancestor(&theirs.id(), &mine.id()));
        assert!(!log.dag().is_ancestor(&after.id(), &mine.id()));
        let st = log.state();
        assert!(st.is_valid(&mine.id()));
        assert!(st.contested && st.frozen);
        // A key that was never a root answers nothing.
        let stranger = phrase(36).root_signing_key();
        assert!(log
            .replace_root(&stranger, &phrase(37), Some(&theirs.id()))
            .is_err());
    }

    /// `identity.md#evaluating-a-log`: the keys a removed key added are
    /// found, to be shown; and a lost key's entries nothing built on are
    /// listed, and kept only where the person chooses.
    #[test]
    fn a_lost_keys_work_is_listed_and_kept_by_choice() {
        let d1 = DeviceKeys::generate();
        let p = phrase(38);
        let root = p.root_signing_key();
        let Created { mut log, .. } =
            IdentityLog::create_with(p, &d1, HybridKeyPair::generate()).unwrap();
        // d1 (admin) adds an admin, which adds a device.
        let admin = DeviceKeys::generate();
        log.add_key(
            &d1.signing,
            &admin.request(&log.id(), Power::Admin).unwrap(),
            None,
        )
        .unwrap();
        let phone = DeviceKeys::generate();
        let added = log
            .add_key(
                &admin.signing,
                &phone.request(&log.id(), Power::Device).unwrap(),
                None,
            )
            .unwrap();
        assert_eq!(log.added_by(&admin.key()), [phone.key()]);
        assert!(log.added_by(&phone.key()).is_empty());
        // The admin is lost: nobody built on its addition of the phone,
        // nor on two entries after it.
        let a = log
            .append(&admin.signing, vec![IdentityOp::wrap(&[])])
            .unwrap();
        let b = log
            .append(&admin.signing, vec![IdentityOp::wrap(&[])])
            .unwrap();
        let listed = [added.id(), a.id(), b.id()];
        assert_eq!(log.unbuilt_on(&admin.key()), listed);
        // Keeping `a` keeps it and its past, and not `b`.
        let mut kept = copy(&log);
        let e = kept
            .remove_lost_key_keeping(&root, &admin.key(), &[a.id()])
            .unwrap();
        assert_eq!(e.parents(), [a.id()]);
        let st = kept.state();
        assert!(st.is_valid(&a.id()) && !st.is_valid(&b.id()));
        assert!(st.is_valid(&added.id()) && st.keys.contains_key(&phone.key()));
        // Only what is listed may be chosen.
        let mut other = copy(&log);
        let first = other.id();
        assert!(other
            .remove_lost_key_keeping(&root, &admin.key(), &[first])
            .is_err());
        // Keeping nothing is `remove_lost_key`.
        let e = log.remove_lost_key(&root, &admin.key()).unwrap();
        assert!(listed.iter().all(|x| !e.parents().contains(x)));
        assert!(!log.state().keys.contains_key(&phone.key()));
    }

    #[test]
    fn root_replacement_and_contest_freeze() {
        let d1 = DeviceKeys::generate();
        let p = phrase(3);
        let root = p.root_signing_key();
        let Created { mut log, .. } =
            IdentityLog::create_with(p, &d1, HybridKeyPair::generate()).unwrap();
        let g = log.id();
        let rep = |n: u8| {
            let np = phrase(n);
            let nk = np.root_signing_key();
            let proof = add_key_proof(&nk, &g, Power::Root, None).unwrap();
            EntryBuilder::new(g, &[g])
                .op(IdentityOp::add_key(
                    nk.public_key(),
                    Algorithm::Root1,
                    Power::Root,
                    None,
                    Some(proof),
                    Some(np.recovery_key_pair().public_key()),
                ))
                .op(IdentityOp::remove_key(root.fingerprint()))
                .sign(&root)
                .unwrap()
        };
        let a = rep(4);
        log.insert(a.clone()).unwrap();
        let st = log.state();
        assert!(st.is_valid(&a.id()));
        assert_eq!(st.roots.len(), 1);
        assert!(st
            .roots
            .contains_key(&phrase(4).root_signing_key().fingerprint()));
        // a concurrent replacement of the same root: no guardians, frozen
        log.insert(rep(5)).unwrap();
        let st = log.state();
        assert!(st.contested && st.frozen);
    }

    /// D154 (`identity.md#contested-identities`, `current_key` in
    /// `model/rules.md`): a frozen identity has no current encryption key,
    /// not even its genesis one, so nothing is sealed to it. A key set
    /// before the freeze, by a device key, is not one either.
    #[test]
    fn a_frozen_identity_has_no_encryption_key() {
        let d1 = DeviceKeys::generate();
        let p = phrase(6);
        let root = p.root_signing_key();
        let genesis_key = HybridKeyPair::generate();
        let held = HybridKeyPair::from_secret_bytes(&genesis_key.secret_bytes());
        let Created { mut log, .. } = IdentityLog::create_with(p, &d1, genesis_key).unwrap();
        let fresh = HybridKeyPair::generate();
        let first = log.state().encryption_key.clone().unwrap();
        log.set_encryption_key(&d1.signing, &fresh, std::slice::from_ref(&held))
            .unwrap();
        let st = log.state();
        assert_eq!(
            &st.encryption_key.as_ref().unwrap().public,
            fresh.public_key()
        );
        assert_ne!(st.encryption_key.as_ref().unwrap().entry, first.entry);
        // two replacements of the root, neither knowing the other, and no
        // guardians: frozen
        log.replace_root(&root, &phrase(7), None).unwrap();
        let g = log.id();
        let np = phrase(8);
        let nk = np.root_signing_key();
        let proof = add_key_proof(&nk, &g, Power::Root, None).unwrap();
        let other = EntryBuilder::new(g, &[g])
            .op(IdentityOp::add_key(
                nk.public_key(),
                Algorithm::Root1,
                Power::Root,
                None,
                Some(proof),
                Some(np.recovery_key_pair().public_key()),
            ))
            .op(IdentityOp::remove_key(root.fingerprint()))
            .sign(&root)
            .unwrap();
        log.insert(other).unwrap();
        let st = log.state();
        assert!(st.frozen);
        assert_eq!(st.encryption_key, None, "nothing is sealed to it");
    }

    /// `identity.md#operations`: the genesis MUST add one root key, with
    /// its recovery public key, MUST be signed by it, and MUST hold
    /// `set_recovery`. A genesis short of any of these begins no log; one
    /// that has them and nothing else does.
    #[test]
    fn a_genesis_that_breaks_its_musts_begins_no_log() {
        use crate::entry::EntryBuilder;
        let device = DeviceKeys::generate();
        let p = phrase(21);
        let root = p.root_signing_key();
        let recovery = p.recovery_key_pair();
        let root_add = |key: &RootKey, rk: Option<&HybridPublicKey>| {
            IdentityOp::add_key(
                key.public_key(),
                Algorithm::Root1,
                Power::Root,
                None,
                None,
                rk,
            )
        };
        let admin = IdentityOp::add_key(
            device.signing.public_key(),
            Algorithm::MlDsa44,
            Power::Admin,
            Some(device.link.public_key()),
            Some(
                add_key_proof(
                    &device.signing,
                    &root.fingerprint(),
                    Power::Admin,
                    Some(device.link.public_key()),
                )
                .unwrap(),
            ),
            None,
        );
        let policy = IdentityOp::set_recovery_unguarded(None, None);
        let genesis = |ops: Vec<IdentityOp>, by: &dyn IdentitySigner| {
            let mut b = EntryBuilder::genesis(Protocol::draft());
            for op in ops {
                b = b.op(op);
            }
            IdentityLog::from_genesis(b.sign(by).unwrap())
        };
        // the least that is enough: a root with its recovery key, and a policy
        let least = genesis(
            vec![root_add(&root, Some(recovery.public_key())), policy.clone()],
            &root,
        )
        .unwrap();
        assert_eq!(least.state().power(&root.fingerprint()), Some(Power::Root));
        let other_root = phrase(22);
        for (what, ops, by, why) in [
            (
                "no root",
                vec![admin.clone(), policy.clone()],
                &root as &dyn IdentitySigner,
                "exactly one root key",
            ),
            (
                "two roots",
                vec![
                    root_add(&root, Some(recovery.public_key())),
                    root_add(
                        &other_root.root_signing_key(),
                        Some(other_root.recovery_key_pair().public_key()),
                    ),
                    policy.clone(),
                ],
                &root,
                "exactly one root key",
            ),
            (
                "signed by its first device",
                vec![
                    root_add(&root, Some(recovery.public_key())),
                    admin.clone(),
                    policy.clone(),
                ],
                &device.signing,
                "signed by its root key",
            ),
            (
                "a root with no recovery key",
                vec![root_add(&root, None), admin.clone(), policy.clone()],
                &root,
                "the root names its recovery key",
            ),
            (
                "no set_recovery",
                vec![root_add(&root, Some(recovery.public_key())), admin.clone()],
                &root,
                "set_recovery",
            ),
            (
                "two of them",
                vec![
                    root_add(&root, Some(recovery.public_key())),
                    policy.clone(),
                    policy.clone(),
                ],
                &root,
                "set_recovery",
            ),
            (
                "one that names the policy it changes",
                vec![
                    root_add(&root, Some(recovery.public_key())),
                    IdentityOp::set_recovery_unguarded(Some([7; 32]), None),
                ],
                &root,
                "set_recovery",
            ),
            (
                "one that names its controller",
                vec![
                    root_add(&root, Some(recovery.public_key())),
                    IdentityOp::set_recovery_unguarded(None, Some(root.fingerprint())),
                ],
                &root,
                "set_recovery",
            ),
        ] {
            assert!(
                matches!(genesis(ops, by), Err(Error::BadGenesis(w)) if w == why),
                "{what}"
            );
        }
    }

    /// Of two `set_encryption_key` in one entry the later in its op list is
    /// the current key (`identity.md#the-identity-encryption-key`), and the
    /// tip the next key chain carries.
    #[test]
    fn of_two_encryption_keys_in_one_entry_the_later_is_current() {
        let words = phrase(27);
        let d1 = DeviceKeys::generate();
        let Created { mut log, .. } =
            IdentityLog::create_with(phrase(27), &d1, HybridKeyPair::generate()).unwrap();
        let keys = [HybridKeyPair::generate(), HybridKeyPair::generate()];
        let set = |k: &HybridKeyPair| IdentityOp::set_encryption_key(k.public_key(), &[], &[], &[]);
        log.append(&words.root_signing_key(), keys.iter().map(set).collect())
            .unwrap();
        let current = log.state().encryption_key.clone().unwrap().public;
        assert_eq!(&current, keys[1].public_key());
        assert_eq!(log.key_tips(), vec![keys[1].public_key().clone()]);
    }

    /// `identity.md#guardian-decisions`: nobody guards themselves. A policy
    /// that names the identity itself, and a confirmation in its own log
    /// that opens the commitment, settle nothing.
    #[test]
    fn nobody_guards_themselves() {
        let words = phrase(26);
        let root = words.root_signing_key();
        let d1 = DeviceKeys::generate();
        let Created { mut log, .. } =
            IdentityLog::create_with(phrase(26), &d1, HybridKeyPair::generate()).unwrap();
        let salt = [5u8; 32];
        let record = seal(d1.link.public_key(), b"guardian", b"test");
        let itself = guardian_commitment(&salt, &log.id());
        let changes = Some(log.id());
        let policy = IdentityOp::set_recovery(&[itself], 1, 0, &[record], None, &[], changes, None);
        let policy = log.append(&root, vec![policy]).unwrap();
        assert!(log.state().in_effect.contains(&policy.id()));
        let taker = RootKey::generate();
        let recovery = IdentityOp::recover(
            taker.public_key(),
            &[],
            HybridKeyPair::generate().public_key(),
            policy.id(),
            HybridKeyPair::generate().public_key(),
        );
        let recovery = EntryBuilder::new(log.id(), &log.heads())
            .op(recovery)
            .sign(&taker)
            .unwrap();
        log.insert(recovery.clone()).unwrap();
        let own = EntryBuilder::new(log.id(), &[policy.id()])
            .op(IdentityOp::confirm(recovery.id(), 1, salt, None))
            .sign(&root)
            .unwrap();
        log.insert(own.clone()).unwrap();
        for st in [log.state(), evaluate_together(&[&log])[0].clone().into()] {
            assert!(st.is_valid(&own.id()), "an entry like any other");
            assert!(!st.in_effect.contains(&recovery.id()));
            assert_eq!(st.power(&taker.fingerprint()), None);
            assert_eq!(st.power(&root.fingerprint()), Some(Power::Root));
        }
    }

    /// `identity.md#operations`: an op allowed to no key does nothing in a
    /// genesis, which stands without it; and a later entry that carries a
    /// protocol record, whatever it holds, is malformed.
    #[test]
    fn nothing_else_spoils_a_genesis_and_nothing_later_names_a_base() {
        use cardinal_encoding::Record;
        let words = phrase(27);
        let root = words.root_signing_key();
        let recovery = words.recovery_key_pair();
        let genesis = EntryBuilder::genesis(Protocol::draft())
            .op(IdentityOp::add_key(
                root.public_key(),
                Algorithm::Root1,
                Power::Root,
                None,
                None,
                Some(recovery.public_key()),
            ))
            .op(IdentityOp::set_recovery_unguarded(None, None))
            .op(IdentityOp::from_record(Record::new().with(0, 99u32)))
            .op(IdentityOp::from_record(Record::new().with(0, 2u32)))
            .sign(&root)
            .unwrap();
        let log = IdentityLog::from_genesis(genesis).unwrap();
        assert!(log.state().is_valid(&log.id()));
        assert_eq!(log.state().power(&root.fingerprint()), Some(Power::Root));
        let later = EntryBuilder::new(log.id(), &[log.id()]);
        assert!(later.clone().sign(&root).is_ok());
        for value in [
            cardinal_encoding::Value::from(Protocol::draft().to_record()),
            1u32.into(),
        ] {
            let with = later.clone().extra_field(5, value);
            assert!(with.sign(&root).is_err());
        }
    }

    /// `identity.md#operations`, "an op not written as its table says is
    /// allowed to no key": an `add_key` of a device or admin key without a
    /// link key, or with a power other than 1, 2 or 3, though its proof is
    /// good over what it carries. Its entry is invalid and stays in the
    /// log, and the next entry is judged as usual.
    #[test]
    fn an_add_key_not_written_as_its_table_says_adds_nothing() {
        use cardinal_encoding::Record;
        let d1 = DeviceKeys::generate();
        let Created { mut log, .. } =
            IdentityLog::create_with(phrase(23), &d1, HybridKeyPair::generate()).unwrap();
        let id = log.id();
        let d2 = DeviceKeys::generate();
        let add = |power: u64, link: bool| {
            let link_key = link.then(|| d2.link.public_key());
            let proof = d2
                .signing
                .sign(
                    ADD_KEY_CONTEXT,
                    &crate::entry::add_key_proof_message(&id, &d2.key(), power, link_key),
                )
                .unwrap();
            IdentityOp::from_record(
                Record::new()
                    .with(0, 1u32)
                    .with(1, d2.signing.public_key().to_vec())
                    .with(2, power)
                    .with_opt(3, link_key.map(|k| k.to_record()))
                    .with(5, proof)
                    .with(7, Algorithm::MlDsa44.id()),
            )
        };
        for (what, op) in [
            ("a device without a link key", add(1, false)),
            ("an admin without a link key", add(2, false)),
            ("power 0", add(0, true)),
            ("power 4", add(4, true)),
        ] {
            let e = log.append(&d1.signing, vec![op]).unwrap();
            let st = log.state();
            assert!(!st.is_valid(&e.id()), "{what}");
            assert_eq!(st.power(&d2.key()), None, "{what}");
            assert!(log.entries().any(|x| x.id() == e.id()), "{what}: kept");
        }
        // the same key, written as the table says, after them all
        let e = log.append(&d1.signing, vec![add(1, true)]).unwrap();
        assert!(log.state().is_valid(&e.id()));
        assert_eq!(log.state().power(&d2.key()), Some(Power::Device));
    }

    /// `encoding.md#unknown-fields`: an op with fields its table does not
    /// list is still that op. An `add_key` and a `remove_key` that carry
    /// one act as they would without it, and keep it.
    #[test]
    fn an_op_with_fields_it_does_not_define_is_still_that_op() {
        use cardinal_encoding::Value;
        let d1 = DeviceKeys::generate();
        let Created { mut log, .. } =
            IdentityLog::create_with(phrase(24), &d1, HybridKeyPair::generate()).unwrap();
        let d2 = DeviceKeys::generate();
        let req = d2.request(&log.id(), Power::Device).unwrap();
        let mut add = IdentityOp::add_key(
            &req.public,
            Algorithm::MlDsa44,
            req.power,
            Some(&req.link_key),
            Some(req.proof.clone()),
            None,
        )
        .record()
        .clone();
        add.insert(9, "later");
        add.insert(40, Value::list([Value::from(1u32)]));
        let e = log
            .append(&d1.signing, vec![IdentityOp::from_record(add.clone())])
            .unwrap();
        assert!(log.state().is_valid(&e.id()));
        assert_eq!(log.state().power(&d2.key()), Some(Power::Device));
        assert_eq!(e.ops()[0].record(), &add, "kept as written");
        let mut remove = IdentityOp::remove_key(d2.key()).record().clone();
        remove.insert(7, [1u8; 32]);
        let e = log
            .append(&d1.signing, vec![IdentityOp::from_record(remove)])
            .unwrap();
        assert!(log.state().is_valid(&e.id()));
        assert_eq!(log.state().power(&d2.key()), None);
    }

    /// `identity.md#entries`: entries MUST NOT exceed 64 KiB. One of
    /// exactly 64 KiB is written, read and judged; one byte more is
    /// neither written nor read.
    #[test]
    fn an_entry_is_at_most_64_kib() {
        use crate::entry::{EntryBuilder, MAX_ENTRY_SIZE};
        use cardinal_encoding::SignedObject;
        let d1 = DeviceKeys::generate();
        let Created { mut log, .. } =
            IdentityLog::create_with(phrase(25), &d1, HybridKeyPair::generate()).unwrap();
        let (id, heads) = (log.id(), log.heads());
        let built = |pad: usize| {
            EntryBuilder::new(id, &heads)
                .op(IdentityOp::remove_key([9; 32]))
                .extra_field(30, vec![0u8; pad])
        };
        let signed = |pad: usize| {
            let mut obj = SignedObject::new(built(pad).record());
            cardinal_crypto::sign_identity_object(&mut obj, &d1.signing).unwrap();
            obj.encode()
        };
        let mut pad = 60_000;
        while signed(pad).len() != MAX_ENTRY_SIZE {
            let n = signed(pad).len();
            pad = if n < MAX_ENTRY_SIZE {
                pad + (MAX_ENTRY_SIZE - n)
            } else {
                pad - 1
            };
        }
        assert_eq!(MAX_ENTRY_SIZE, 64 * 1024);
        let at = built(pad).sign(&d1.signing).unwrap();
        assert_eq!(at.encode().len(), 64 * 1024);
        assert!(IdentityEntry::decode(&at.encode()).is_ok());
        log.insert(at.clone()).unwrap();
        assert!(log.state().is_valid(&at.id()));
        let over = signed(pad + 1);
        assert_eq!(over.len(), 64 * 1024 + 1);
        assert!(matches!(
            built(pad + 1).sign(&d1.signing),
            Err(Error::TooLarge)
        ));
        assert!(matches!(IdentityEntry::decode(&over), Err(Error::TooLarge)));
        assert!(matches!(log.insert_bytes(&over), Err(Error::TooLarge)));
    }

    /// `identity.md#entries`: the parents of a new entry SHOULD be all
    /// current heads the author knows. Two entries written beside each
    /// other are both parents of the next this device writes, and only
    /// they are.
    #[test]
    fn a_new_entry_names_every_head_as_its_parent() {
        use crate::entry::EntryBuilder;
        let d1 = DeviceKeys::generate();
        let Created { mut log, .. } =
            IdentityLog::create_with(phrase(26), &d1, HybridKeyPair::generate()).unwrap();
        let (id, g) = (log.id(), log.heads());
        assert_eq!(g.len(), 1);
        let beside = |n: u8| {
            EntryBuilder::new(id, &g)
                .op(IdentityOp::remove_key([n; 32]))
                .sign(&d1.signing)
                .unwrap()
        };
        let (x, y) = (beside(1), beside(2));
        log.insert(x.clone()).unwrap();
        log.insert(y.clone()).unwrap();
        let mut both = vec![x.id(), y.id()];
        both.sort_unstable();
        let mut heads = log.heads();
        heads.sort_unstable();
        assert_eq!(heads, both);
        let next = log
            .append(&d1.signing, vec![IdentityOp::remove_key([3; 32])])
            .unwrap();
        let mut parents = next.parents().to_vec();
        parents.sort_unstable();
        assert_eq!(parents, both);
        assert_eq!(log.heads(), vec![next.id()]);
        let after = log
            .append(&d1.signing, vec![IdentityOp::remove_key([4; 32])])
            .unwrap();
        assert_eq!(after.parents(), &[next.id()]);
    }

    /// D185 (`identity.md#keys-named-by-fingerprint`): a signature record
    /// names its key by fingerprint, and the verifier finds the whole key
    /// in the `add_key` that added it. An entry whose signature does not
    /// verify by that key is not that entry: refused on arrival, once its
    /// parents are here.
    #[test]
    fn an_entry_is_checked_by_the_key_its_fingerprint_names() {
        let d1 = DeviceKeys::generate();
        let Created { mut log, .. } =
            IdentityLog::create_with(phrase(40), &d1, HybridKeyPair::generate()).unwrap();
        let good = EntryBuilder::new(log.id(), &[log.id()])
            .op(IdentityOp::remove_key([4; 32]))
            .sign(&d1.signing)
            .unwrap();
        // the same entry with one byte of its signature changed
        let mut bytes = good.encode();
        let n = bytes.len();
        bytes[n - 1] ^= 1;
        let bad = IdentityEntry::decode(&bytes).unwrap();
        assert_eq!(bad.id(), good.id());
        assert!(matches!(log.insert(bad), Err(Error::NotAuthorized(_))));
        assert!(log.get(&good.id()).is_none());
        // signed by another key under the fingerprint of d1's
        let d2 = DeviceKeys::generate();
        let mut obj = good.signed().clone();
        let theirs = d2.signing.sign(b"cardinal 2 object", &obj.id()).unwrap();
        obj.sign_with(&[d1.key()], |_, _| theirs.clone());
        let forged = IdentityEntry::from_signed(obj).unwrap();
        assert!(matches!(log.insert(forged), Err(Error::NotAuthorized(_))));
        // and the entry as signed is taken
        assert!(matches!(log.insert(good), Ok(Inserted::Added(_))));
    }

    /// D183: an `add_key` naming an algorithm this software does not have
    /// holds the whole log unjudged, as a base it does not know does.
    #[test]
    fn an_algorithm_this_software_lacks_holds_the_log_unjudged() {
        use cardinal_encoding::Record;
        let d1 = DeviceKeys::generate();
        let Created { mut log, .. } =
            IdentityLog::create_with(phrase(41), &d1, HybridKeyPair::generate()).unwrap();
        assert!(!log.state().held_unjudged());
        let link = HybridKeyPair::generate();
        let op = IdentityOp::from_record(
            Record::new()
                .with(0, 1u32)
                .with(1, vec![7u8; 900])
                .with(2, 1u32)
                .with(3, link.public_key().to_record())
                .with(5, vec![1u8; 700])
                .with(7, [9u8; 32]),
        );
        assert!(matches!(op.body(), OpBody::AddKey { .. }));
        log.append(&d1.signing, vec![op]).unwrap();
        let st = log.state();
        assert!(st.held_unjudged());
        assert_eq!(st.unknown_algorithm, Some([9; 32]));
        assert!(st.keys.is_empty() && st.valid.is_empty());
    }

    /// An `add_key` of a key of algorithm `[9; 32]`, which this software
    /// does not have, with a proof nobody here can check.
    fn made_up_add_key(power: u32) -> IdentityOp {
        use cardinal_encoding::Record;
        let link = HybridKeyPair::generate();
        IdentityOp::from_record(
            Record::new()
                .with(0, 1u32)
                .with(1, vec![7u8; 900])
                .with(2, power)
                .with(3, link.public_key().to_record())
                .with(5, vec![1u8; 700])
                .with(7, [9u8; 32]),
        )
    }

    /// `e`, signed instead by `key` with bytes nobody can check: what a
    /// key of an algorithm this software lacks, or a forger naming one,
    /// writes.
    fn signed_by_unknown(e: &IdentityEntry, key: KeyId) -> IdentityEntry {
        let mut obj = e.signed().clone();
        obj.sign_with(&[key], |_, _| vec![3u8; 2420]);
        IdentityEntry::from_signed(obj).unwrap()
    }

    /// D211 (`identity.md#operations`): a key of an algorithm this
    /// software lacks signs nothing here, and the log is held only where
    /// that key could change the result. A thief who names one from a
    /// removed key, after its removal, holds nothing: the log is judged,
    /// and what the made-up key "signs" counts for nothing.
    #[test]
    fn a_made_up_algorithm_named_by_a_removed_key_holds_nothing() {
        let d1 = DeviceKeys::generate();
        let Created {
            mut log,
            encryption,
            ..
        } = IdentityLog::create_with(phrase(44), &d1, HybridKeyPair::generate()).unwrap();
        let d2 = DeviceKeys::generate();
        log.add_key(
            &d1.signing,
            &d2.request(&log.id(), Power::Device).unwrap(),
            Some(&encryption),
        )
        .unwrap();
        log.remove_key(&d1.signing, &d2.key()).unwrap();
        let named = log.append(&d2.signing, vec![made_up_add_key(2)]).unwrap();
        let k9 = named
            .ops()
            .iter()
            .find_map(|o| match o.body() {
                OpBody::AddKey { key, .. } => Some(*key),
                _ => None,
            })
            .unwrap();
        let st = log.state();
        assert!(!st.held_unjudged(), "judged: the add_key is invalid");
        assert!(!st.is_valid(&named.id()));
        assert!(st.keys.contains_key(&d1.key()));
        // what it signs, a signature this software cannot check
        let template = EntryBuilder::new(log.id(), &[named.id()])
            .op(IdentityOp::remove_key(d1.key()))
            .sign(&d1.signing)
            .unwrap();
        let by_k9 = signed_by_unknown(&template, k9);
        assert!(matches!(log.insert(by_k9.clone()), Ok(Inserted::Added(_))));
        let st = log.state();
        assert!(!st.held_unjudged());
        assert!(!st.is_valid(&by_k9.id()));
        assert!(st.keys.contains_key(&d1.key()), "it removes nothing");
        // never named as a parent, nor anything after it
        assert_eq!(log.parents_to_write(), vec![named.id()]);
        let next = log.append(&d1.signing, vec![d1.space_key_op()]).unwrap();
        assert_eq!(next.parents(), &[named.id()]);
        // and software never removes a key not in effect
        assert!(log.remove_key(&d1.signing, &k9).is_err());
    }

    /// D211 (`identity.md#operations`): a `recover` never names as a parent
    /// an entry this software cannot check, nor one that descends from
    /// one, whatever was built on it: the parents a guardian proposes, and
    /// those the recovery's device writes, leave them out.
    #[test]
    fn a_recovery_names_no_parent_it_cannot_check() {
        let d1 = DeviceKeys::generate();
        let Created {
            mut log,
            encryption,
            ..
        } = IdentityLog::create_with(phrase(46), &d1, HybridKeyPair::generate()).unwrap();
        let d2 = DeviceKeys::generate();
        log.add_key(
            &d1.signing,
            &d2.request(&log.id(), Power::Device).unwrap(),
            Some(&encryption),
        )
        .unwrap();
        log.remove_key(&d1.signing, &d2.key()).unwrap();
        let named = log.append(&d2.signing, vec![made_up_add_key(2)]).unwrap();
        let k9 = named
            .ops()
            .iter()
            .find_map(|o| match o.body() {
                OpBody::AddKey { key, .. } => Some(*key),
                _ => None,
            })
            .unwrap();
        let template = EntryBuilder::new(log.id(), &[named.id()])
            .op(IdentityOp::remove_key(d1.key()))
            .sign(&d1.signing)
            .unwrap();
        let by_k9 = signed_by_unknown(&template, k9);
        log.insert(by_k9.clone()).unwrap();
        // d1 builds on it, as software that does not know D211 might
        let after = EntryBuilder::new(log.id(), &[by_k9.id()])
            .op(d1.space_key_op())
            .sign(&d1.signing)
            .unwrap();
        log.insert(after.clone()).unwrap();
        let away = log.unchecked_entries();
        assert!(away.contains(&by_k9.id()) && away.contains(&after.id()));
        let parents = log.recovery_parents();
        assert!(!parents.is_empty());
        assert!(
            parents.iter().all(|p| !away.contains(p)),
            "{parents:?} names what this software cannot check"
        );
    }

    /// D211: where the made-up key could change the result, the log is
    /// held: an admin in effect adds it (the old D183 case), or a thief's
    /// stolen admin key adds it before its removal, which then names it
    /// in its past. A device key adding one, which has too little power,
    /// holds nothing.
    #[test]
    fn a_lacked_algorithm_holds_the_log_only_where_it_could_matter() {
        let d1 = DeviceKeys::generate();
        let Created {
            mut log,
            encryption,
            ..
        } = IdentityLog::create_with(phrase(45), &d1, HybridKeyPair::generate()).unwrap();
        let d2 = DeviceKeys::generate();
        log.add_key(
            &d1.signing,
            &d2.request(&log.id(), Power::Device).unwrap(),
            Some(&encryption),
        )
        .unwrap();
        // a device key has too little power to add a key
        let weak = log.append(&d2.signing, vec![made_up_add_key(1)]).unwrap();
        let st = log.state();
        assert!(!st.held_unjudged());
        assert!(!st.is_valid(&weak.id()));
        assert!(st.keys.contains_key(&d2.key()));
        // an admin's add is valid, and the made-up key could add and
        // remove keys: held
        log.append(&d1.signing, vec![made_up_add_key(1)]).unwrap();
        assert!(log.state().held_unjudged());
    }

    /// `spaces.md#authors`: a space key stands for the device or admin key
    /// it is listed for, at a head where that key is in effect and the
    /// listing is in the head's past.
    #[test]
    fn a_space_key_stands_for_the_key_it_is_listed_for() {
        let d1 = DeviceKeys::generate();
        let Created { mut log, .. } =
            IdentityLog::create_with(phrase(42), &d1, HybridKeyPair::generate()).unwrap();
        let one = crate::suites::space_suite_1();
        let before = log.id();
        let listed = log
            .append(&d1.signing, vec![d1.space_key_op()])
            .unwrap()
            .id();
        let st = log.state();
        let sk = d1.space_key();
        assert_eq!(st.space_key_owner_at(&sk, &one, &listed), Some(d1.key()));
        assert_eq!(st.space_key_owner_at(&sk, &one, &before), None);
        assert_eq!(st.space_key_owner_at(&sk, &[3; 32], &listed), None);
        assert_eq!(st.space_key_owner(&sk, &one), Some(d1.key()));
        assert_eq!(st.space_key_owner(&[5; 32], &one), None);
        // a key of small order is refused by space suite 1, and lists none
        let mut small = [0u8; 32];
        small[0] = 1;
        assert!(crate::suites::refuses_space_key(&one, &small));
        assert!(crate::suites::refuses_space_key(&one, &[1; 31]));
        assert!(!crate::suites::refuses_space_key(&one, &sk));
    }

    /// A lost key's removal leaves out what it wrote that no other key
    /// built on, but never its space key listing: left out, the listing
    /// would be invalid, and every space entry it signed would stand for no
    /// key, witnessed or not (`spaces.md#authors`).
    #[test]
    fn a_lost_keys_space_key_listing_is_kept() {
        let d1 = DeviceKeys::generate();
        let Created {
            mut log,
            encryption,
            ..
        } = IdentityLog::create_with(phrase(43), &d1, HybridKeyPair::generate()).unwrap();
        let d2 = DeviceKeys::generate();
        log.add_key(
            &d1.signing,
            &d2.request(&log.id(), Power::Device).unwrap(),
            Some(&encryption),
        )
        .unwrap();
        let listed = log.list_space_key(&d2).unwrap().id();
        let junk = log
            .append(&d2.signing, vec![IdentityOp::remove_key([5; 32])])
            .unwrap()
            .id();
        assert_eq!(log.unbuilt_on(&d2.key()), vec![junk]);
        let removal = log.remove_lost_key(&d1.signing, &d2.key()).unwrap();
        assert!(log.dag().is_ancestor(&listed, &removal.id()));
        assert!(!log.dag().is_ancestor(&junk, &removal.id()));
        let st = log.state();
        let one = crate::suites::space_suite_1();
        assert!(st.is_valid(&listed) && !st.is_valid(&junk));
        assert_eq!(st.space_key_owner(&d2.space_key(), &one), Some(d2.key()));
    }
}
