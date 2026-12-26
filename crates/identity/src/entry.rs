//! Identity entries (kind 2) and their ops (`identity.md#entries`,
//! `identity.md#operations`).
//!
//! An entry is kept as its signed object, whose body bytes are never
//! re-encoded, so unknown fields anywhere in it are preserved and the id
//! never changes. Each op is kept as its record together with a typed
//! reading of the fields this implementation knows.

use cardinal_crypto::suite::{Algorithm, IdentitySigner, ADD_KEY_CONTEXT};
use cardinal_crypto::{HybridPublicKey, Sealed};
use cardinal_encoding::kind::IDENTITY_ENTRY;
use cardinal_encoding::{varint, Kind, Record, SignedObject, Value};

use crate::Error;

/// Entries MUST NOT exceed 64 KiB.
pub const MAX_ENTRY_SIZE: usize = 64 * 1024;

/// An entry id, and an identity id (the id of its genesis entry).
pub type EntryId = [u8; 32];

/// A root, device or admin key, named by its fingerprint,
/// `BLAKE3(algorithm id || key)` (`identity.md#keys-named-by-fingerprint`,
/// D185): everywhere but where the whole key is carried.
pub type KeyId = [u8; 32];

/// A key's power.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Power {
    /// May add or remove nothing.
    Device = 1,
    /// May add device and admin keys and remove device keys.
    Admin = 2,
    /// Offline; may replace itself.
    Root = 3,
}

impl Power {
    /// The power with this value.
    pub fn from_u64(v: u64) -> Option<Power> {
        Some(match v {
            1 => Power::Device,
            2 => Power::Admin,
            3 => Power::Root,
            _ => return None,
        })
    }

    /// The value.
    pub fn value(self) -> u64 {
        self as u64
    }
}

/// A protocol record (`evolution.md#declaring-what-you-speak`): the base
/// a log or a space speaks, and nothing more. Field 2, the extensions it
/// used, is retired (D104): one written before, which software here wrote
/// as an empty list, is read as any unknown field is, and is never written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Protocol {
    /// The base hash; 32 zero bytes for drafts.
    pub base: [u8; 32],
}

impl Protocol {
    /// The draft base.
    pub fn draft() -> Protocol {
        Protocol { base: [0; 32] }
    }

    /// Whether this software knows the base the record names: the base
    /// this specification defines, whose drafts are 32 zero bytes, and no
    /// other (`evolution.md#a-base-a-device-does-not-know`).
    pub fn is_known(&self) -> bool {
        known_base(&self.base)
    }

    /// The record form.
    pub fn to_record(&self) -> Record {
        Record::new().with(1, self.base)
    }

    /// Reads the record form.
    pub fn from_record(r: &Record) -> Result<Protocol, Error> {
        Ok(Protocol {
            base: r.bytes_n(1)?,
        })
    }

    /// Reads an identity's protocol record. An identity has no space
    /// suite, since suites are proper to spaces: under this base a record
    /// with field 3 is malformed (`evolution.md#declaring-what-you-speak`,
    /// D136 amended 2026-12-09). That is this base's rule: a record naming
    /// a base this software does not know is read for its base alone, its
    /// field 3 unread, and held unjudged (D153). A space's genesis reads
    /// its record with [`from_record`](Self::from_record), and its field 3
    /// apart.
    pub fn of_identity(r: &Record) -> Result<Protocol, Error> {
        let p = Self::from_record(r)?;
        if p.is_known() && r.contains(3) {
            return Err(Error::Malformed(
                "an identity's protocol record names no suite",
            ));
        }
        Ok(p)
    }
}

/// Whether this software knows `base`: the base this specification
/// defines, whose drafts are 32 zero bytes, and no other. Every genesis
/// names its base: one with no protocol record is malformed.
pub fn known_base(base: &[u8; 32]) -> bool {
    #[cfg(test)]
    if ALSO_KNOWN.with(|k| k.get()) == Some(*base) {
        return true;
    }
    *base == [0; 32]
}

#[cfg(test)]
thread_local! {
    /// A second base this crate's tests know, on their own thread alone,
    /// read as this one: this software knows one base, and some rules
    /// need two to show (D152).
    pub(crate) static ALSO_KNOWN: std::cell::Cell<Option<[u8; 32]>> =
        const { std::cell::Cell::new(None) };
}

/// A wrap `{1: target signing key, 2: fingerprint of the encryption key,
/// 3: sealed record}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Wrap {
    /// The key it is for.
    pub target: KeyId,
    /// The fingerprint of the wrapped encryption public key.
    pub fingerprint: [u8; 32],
    /// The encryption private key material sealed to the target's link key.
    pub sealed: Sealed,
}

impl Wrap {
    /// The record form.
    pub fn to_record(&self) -> Record {
        Record::new()
            .with(1, self.target)
            .with(2, self.fingerprint)
            .with(3, self.sealed.to_record())
    }

    /// Reads the record form.
    pub fn from_record(r: &Record) -> Result<Wrap, Error> {
        Ok(Wrap {
            target: r.bytes_n(1)?,
            fingerprint: r.bytes_n(2)?,
            sealed: Sealed::from_record(r.record(3)?)?,
        })
    }
}

/// The typed reading of an op.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpBody {
    /// 1 `add_key`.
    AddKey {
        /// The key's fingerprint, under its algorithm.
        key: KeyId,
        /// 1: the whole public key.
        public: Vec<u8>,
        /// The algorithm id: field 7 for a device or admin key, the root
        /// algorithm's for a root, which writes none (D200).
        algorithm: [u8; 32],
        /// Its power (as written; may be out of range).
        power: u64,
        /// Its link key (device and admin keys).
        link_key: Option<HybridPublicKey>,
        /// The proof of possession, a signature by the key added.
        proof: Option<Vec<u8>>,
        /// The recovery public key (roots).
        recovery_key: Option<HybridPublicKey>,
    },
    /// 2 `remove_key`.
    RemoveKey {
        /// The key.
        key: KeyId,
    },
    /// 3 `set_encryption_key`.
    SetEncryptionKey {
        /// The new public key.
        public: HybridPublicKey,
        /// Wraps of the private key to device and admin keys.
        wraps: Vec<Wrap>,
        /// Sealed to recovery public keys and the guardian key.
        recovery_wraps: Vec<Sealed>,
        /// Earlier private keys sealed to the new public key.
        key_chain: Vec<Sealed>,
    },
    /// 4 `wrap`.
    Wrap {
        /// The wraps.
        wraps: Vec<Wrap>,
    },
    /// 5 `set_recovery`.
    SetRecovery {
        /// Guardian commitments.
        commitments: Vec<[u8; 32]>,
        /// The threshold.
        threshold: u64,
        /// The delay in seconds.
        delay: u64,
        /// Sealed guardian records.
        guardian_records: Vec<Sealed>,
        /// The guardian public key.
        guardian_key: Option<HybridPublicKey>,
        /// Recovery wraps of the current encryption key.
        recovery_wraps: Vec<Sealed>,
        /// The policy this changes (absent in genesis).
        changes: Option<EntryId>,
        /// The controller of a policy naming no guardians.
        controller: Option<KeyId>,
    },
    /// 6 `recover`.
    Recover {
        /// The new root key's fingerprint.
        root: KeyId,
        /// 1: the new root key, whole, 64 bytes.
        root_public: Vec<u8>,
        /// Keys to keep.
        keep: Vec<KeyId>,
        /// Link key of the device that receives shares.
        link_key: Option<HybridPublicKey>,
        /// The policy it acts under.
        policy: EntryId,
        /// The new root's recovery public key.
        recovery_key: Option<HybridPublicKey>,
    },
    /// 7 `endorse`, in a guardian's own log.
    Endorse {
        /// The decision.
        decision: EntryId,
        /// Position of the guardian's commitment, from 1.
        position: u64,
        /// Its salt.
        salt: [u8; 32],
    },
    /// 8 `confirm`, in a guardian's own log.
    Confirm {
        /// The decision.
        decision: EntryId,
        /// Position of the guardian's commitment, from 1.
        position: u64,
        /// Its salt.
        salt: [u8; 32],
        /// The sealed share (recoveries only).
        share: Option<Sealed>,
    },
    /// 9 `object`.
    Object {
        /// The decision objected to.
        decision: EntryId,
    },
    /// 10 `set_protocol`.
    SetProtocol {
        /// The protocol record.
        protocol: Protocol,
    },
    /// 11 `add_space_key` (D136, `identity.md#space-keys`): a space key of
    /// a device or admin key, for one space suite. The base reads and keeps
    /// it; the suite field 2 names says what field 3 must be.
    AddSpaceKey {
        /// 1: the device or admin key it is for.
        key: KeyId,
        /// 2: the space suite, by the hash of its document.
        suite: [u8; 32],
        /// 3: the space key, as that suite writes it.
        public: Vec<u8>,
    },
    /// An op the table does not define, whatever its key 0 holds (D104:
    /// there are no extension ops), or an op whose fields do not have the
    /// required types. No key may sign it.
    Malformed,
}

/// One op: its record, preserved, and the typed reading.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityOp {
    record: Record,
    body: OpBody,
}

/// Whether a list of parents names one twice: each is named at most once,
/// in any order (D171).
fn repeats(parents: &[EntryId]) -> bool {
    let mut sorted = parents.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    sorted.len() != parents.len()
}

fn bytes32(v: &Value) -> Result<[u8; 32], Error> {
    v.as_bytes()
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .ok_or(Error::Malformed("expected 32 bytes"))
}

fn list32(r: &Record, key: u64) -> Result<Vec<[u8; 32]>, Error> {
    r.opt_list(key)?
        .unwrap_or(&[])
        .iter()
        .map(bytes32)
        .collect()
}

/// A list an op's row gives: absent is not written as its table says
/// (D171), unlike an entry's parents, absent in a genesis.
fn need_list32(r: &Record, key: u64) -> Result<Vec<[u8; 32]>, Error> {
    r.list(key)?.iter().map(bytes32).collect()
}

fn sealed_list(r: &Record, key: u64) -> Result<Vec<Sealed>, Error> {
    let mut out = Vec::new();
    for v in r.list(key)? {
        let rec = v.as_record().ok_or(Error::Malformed("expected a record"))?;
        out.push(Sealed::from_record(rec)?);
    }
    Ok(out)
}

fn wrap_list(r: &Record, key: u64) -> Result<Vec<Wrap>, Error> {
    let mut out = Vec::new();
    for v in r.list(key)? {
        let rec = v.as_record().ok_or(Error::Malformed("expected a record"))?;
        out.push(Wrap::from_record(rec)?);
    }
    Ok(out)
}

fn opt_hybrid(r: &Record, key: u64) -> Result<Option<HybridPublicKey>, Error> {
    match r.opt_record(key)? {
        Some(k) => Ok(Some(HybridPublicKey::from_record(k)?)),
        None => Ok(None),
    }
}

impl IdentityOp {
    /// Reads an op record. An op whose number is unknown or whose fields
    /// are malformed reads as [`OpBody::Malformed`]; it is kept, and makes
    /// its entry invalid.
    pub fn from_record(record: Record) -> IdentityOp {
        let body = Self::parse(&record).unwrap_or(OpBody::Malformed);
        IdentityOp { record, body }
    }

    fn parse(r: &Record) -> Result<OpBody, Error> {
        let n = match r.get(0).and_then(Kind::from_value) {
            Some(Kind::Core(n)) => n,
            // a 32-byte key 0 named an extension once: no op now
            Some(Kind::Named(_)) | None => return Ok(OpBody::Malformed),
        };
        // An op not written as its table says is allowed to no key (D137,
        // `identity.md#operations`): a root has no link key and a device
        // or admin no recovery key; a `recover` has both its keys; a
        // `set_recovery` has a record for each commitment. And (D171) an
        // op missing a field its row gives, unless the row says when it is
        // absent, or with a field of another type: every list included,
        // empty where there is nothing to list, and `set_recovery`'s
        // threshold and delay.
        Ok(match n {
            1 => {
                let power = r.uint(2)?;
                let link_key = opt_hybrid(r, 3)?;
                let recovery_key = opt_hybrid(r, 6)?;
                let named: Option<[u8; 32]> = r.opt_bytes_n(7)?;
                // a device or admin key names its algorithm, a root none
                // (D183, D200)
                let (misshapen, algorithm) = match (power, named) {
                    (1 | 2, Some(a)) => (recovery_key.is_some(), a),
                    (1 | 2, None) => (true, [0; 32]),
                    (3, None) => (link_key.is_some(), Algorithm::Root1.id()),
                    (3, Some(_)) => (true, [0; 32]),
                    (_, a) => (false, a.unwrap_or([0; 32])),
                };
                if misshapen {
                    return Ok(OpBody::Malformed);
                }
                let public = r.bytes(1)?.to_vec();
                // a key of the length its algorithm gives, and not weak; a
                // root's algorithm signs as a root only (algorithms/root-1.md)
                match Algorithm::from_id(&algorithm) {
                    Some(Algorithm::Root1) if power != 3 => return Ok(OpBody::Malformed),
                    Some(a) if a.is_weak(&public) => return Ok(OpBody::Malformed),
                    _ => {}
                }
                OpBody::AddKey {
                    key: cardinal_crypto::fingerprint(&algorithm, &public),
                    public,
                    algorithm,
                    power,
                    link_key,
                    proof: r.opt_bytes(5)?.map(<[u8]>::to_vec),
                    recovery_key,
                }
            }
            2 => OpBody::RemoveKey { key: r.bytes_n(1)? },
            3 => OpBody::SetEncryptionKey {
                public: HybridPublicKey::from_record(r.record(1)?)?,
                wraps: wrap_list(r, 2)?,
                recovery_wraps: sealed_list(r, 3)?,
                key_chain: sealed_list(r, 4)?,
            },
            4 => OpBody::Wrap {
                wraps: wrap_list(r, 1)?,
            },
            5 => {
                let commitments = need_list32(r, 1)?;
                let guardian_records = sealed_list(r, 4)?;
                // at most 32 guardians (D179)
                if guardian_records.len() != commitments.len()
                    || commitments.len() > crate::guardians::MAX_GUARDIANS
                {
                    return Ok(OpBody::Malformed);
                }
                // A policy with no data recovery leaves field 5 out, and
                // field 6 out or empty; one with a guardian key has its
                // wraps (D171).
                let guardian_key = opt_hybrid(r, 5)?;
                let recovery_wraps = match guardian_key {
                    None if !r.contains(6) => Vec::new(),
                    _ => sealed_list(r, 6)?,
                };
                OpBody::SetRecovery {
                    commitments,
                    threshold: r.uint(2)?,
                    delay: r.uint(3)?,
                    guardian_records,
                    guardian_key,
                    recovery_wraps,
                    changes: r.opt_bytes_n(7)?,
                    controller: r.opt_bytes_n(8)?,
                }
            }
            6 => {
                let link_key = opt_hybrid(r, 3)?;
                let recovery_key = opt_hybrid(r, 5)?;
                if link_key.is_none() || recovery_key.is_none() {
                    return Ok(OpBody::Malformed);
                }
                // a whole root key, 64 bytes, its Ed25519 half not of small
                // order
                let root_public = r.bytes(1)?.to_vec();
                if Algorithm::Root1.is_weak(&root_public) {
                    return Ok(OpBody::Malformed);
                }
                OpBody::Recover {
                    root: Algorithm::Root1.fingerprint(&root_public),
                    root_public,
                    keep: need_list32(r, 2)?,
                    link_key,
                    policy: r.bytes_n(4)?,
                    recovery_key,
                }
            }
            7 => OpBody::Endorse {
                decision: r.bytes_n(1)?,
                position: r.uint(2)?,
                salt: r.bytes_n(3)?,
            },
            8 => OpBody::Confirm {
                decision: r.bytes_n(1)?,
                position: r.uint(2)?,
                salt: r.bytes_n(3)?,
                share: match r.opt_record(4)? {
                    Some(s) => Some(Sealed::from_record(s)?),
                    None => None,
                },
            },
            9 => OpBody::Object {
                decision: r.bytes_n(1)?,
            },
            // one naming a suite under this base is not written as its
            // table says; under a base this software does not know, its
            // field 3 is unread (D153)
            10 => OpBody::SetProtocol {
                protocol: Protocol::of_identity(r.record(1)?)?,
            },
            11 => OpBody::AddSpaceKey {
                key: r.bytes_n(1)?,
                suite: r.bytes_n(2)?,
                public: r.bytes(3)?.to_vec(),
            },
            _ => OpBody::Malformed,
        })
    }

    /// The record, as written.
    pub fn record(&self) -> &Record {
        &self.record
    }

    /// The typed reading.
    pub fn body(&self) -> &OpBody {
        &self.body
    }

    /// `add_key` of the whole key `public` of `algorithm`. `proof` is
    /// required except for the genesis root. Field 7 names the algorithm
    /// of a device or admin key; a root writes none.
    pub fn add_key(
        public: &[u8],
        algorithm: Algorithm,
        power: Power,
        link_key: Option<&HybridPublicKey>,
        proof: Option<Vec<u8>>,
        recovery_key: Option<&HybridPublicKey>,
    ) -> IdentityOp {
        let r = Record::new()
            .with(0, 1u32)
            .with(1, public.to_vec())
            .with(2, power.value() as u32)
            .with_opt(3, link_key.map(|k| k.to_record()))
            .with_opt(5, proof)
            .with_opt(6, recovery_key.map(|k| k.to_record()))
            .with_opt(7, (power != Power::Root).then(|| algorithm.id()));
        IdentityOp::from_record(r)
    }

    /// `add_space_key`: `public`, a space key of `suite`, for the device or
    /// admin key `key`. Alone in its entry (D136).
    pub fn add_space_key(key: KeyId, suite: [u8; 32], public: &[u8]) -> IdentityOp {
        IdentityOp::from_record(
            Record::new()
                .with(0, 11u32)
                .with(1, key)
                .with(2, suite)
                .with(3, public.to_vec()),
        )
    }

    /// `remove_key`.
    pub fn remove_key(key: KeyId) -> IdentityOp {
        IdentityOp::from_record(Record::new().with(0, 2u32).with(1, key))
    }

    /// `set_encryption_key`.
    pub fn set_encryption_key(
        public: &HybridPublicKey,
        wraps: &[Wrap],
        recovery_wraps: &[Sealed],
        key_chain: &[Sealed],
    ) -> IdentityOp {
        let r = Record::new()
            .with(0, 3u32)
            .with(1, public.to_record())
            .with(2, Value::list(wraps.iter().map(Wrap::to_record)))
            .with(3, Value::list(recovery_wraps.iter().map(Sealed::to_record)))
            .with(4, Value::list(key_chain.iter().map(Sealed::to_record)));
        IdentityOp::from_record(r)
    }

    /// `wrap`.
    pub fn wrap(wraps: &[Wrap]) -> IdentityOp {
        IdentityOp::from_record(
            Record::new()
                .with(0, 4u32)
                .with(1, Value::list(wraps.iter().map(Wrap::to_record))),
        )
    }

    /// `set_recovery` naming no guardians: the policy of a guardian-less
    /// identity. `changes` and `controller` are absent in genesis.
    pub fn set_recovery_unguarded(
        changes: Option<EntryId>,
        controller: Option<KeyId>,
    ) -> IdentityOp {
        let r = Record::new()
            .with(0, 5u32)
            .with(1, Value::List(Vec::new()))
            .with(2, 0u32)
            .with(3, 0u32)
            .with(4, Value::List(Vec::new()))
            .with_opt(7, changes)
            .with_opt(8, controller);
        IdentityOp::from_record(r)
    }

    /// `set_recovery` naming guardians by their commitments, with their
    /// sealed records, and, for data recovery, the guardian key and a
    /// recovery wrap of the current encryption key to it.
    #[allow(clippy::too_many_arguments)]
    pub fn set_recovery(
        commitments: &[[u8; 32]],
        threshold: u64,
        delay: u64,
        guardian_records: &[Sealed],
        guardian_key: Option<&HybridPublicKey>,
        recovery_wraps: &[Sealed],
        changes: Option<EntryId>,
        controller: Option<KeyId>,
    ) -> IdentityOp {
        let r = Record::new()
            .with(0, 5u32)
            .with(1, Value::list(commitments.iter().map(|c| Value::from(*c))))
            .with(2, threshold)
            .with(3, delay)
            .with(
                4,
                Value::list(guardian_records.iter().map(Sealed::to_record)),
            )
            .with_opt(5, guardian_key.map(|k| k.to_record()))
            .with(6, Value::list(recovery_wraps.iter().map(Sealed::to_record)))
            .with_opt(7, changes)
            .with_opt(8, controller);
        IdentityOp::from_record(r)
    }

    /// `recover`, naming the whole new root key.
    pub fn recover(
        root: &[u8],
        keep: &[KeyId],
        link_key: &HybridPublicKey,
        policy: EntryId,
        recovery_key: &HybridPublicKey,
    ) -> IdentityOp {
        let r = Record::new()
            .with(0, 6u32)
            .with(1, root.to_vec())
            .with(2, Value::list(keep.iter().map(|k| Value::from(*k))))
            .with(3, link_key.to_record())
            .with(4, policy)
            .with(5, recovery_key.to_record());
        IdentityOp::from_record(r)
    }

    /// `endorse`, for the guardian's own log.
    pub fn endorse(decision: EntryId, position: u64, salt: [u8; 32]) -> IdentityOp {
        let r = Record::new()
            .with(0, 7u32)
            .with(1, decision)
            .with(2, position)
            .with(3, salt);
        IdentityOp::from_record(r)
    }

    /// `confirm`, for the guardian's own log; `share` for recoveries only.
    pub fn confirm(
        decision: EntryId,
        position: u64,
        salt: [u8; 32],
        share: Option<&Sealed>,
    ) -> IdentityOp {
        let r = Record::new()
            .with(0, 8u32)
            .with(1, decision)
            .with(2, position)
            .with(3, salt)
            .with_opt(4, share.map(Sealed::to_record));
        IdentityOp::from_record(r)
    }

    /// `object`.
    pub fn object(decision: EntryId) -> IdentityOp {
        IdentityOp::from_record(Record::new().with(0, 9u32).with(1, decision))
    }

    /// `set_protocol`.
    pub fn set_protocol(protocol: &Protocol) -> IdentityOp {
        IdentityOp::from_record(Record::new().with(0, 10u32).with(1, protocol.to_record()))
    }
}

/// The message an added key signs to prove possession, under the context
/// `cardinal 2 add key`: `binding || fingerprint(key) || varint(power) ||
/// encoding of link key`, where `binding` is the identity id, or the root
/// key's fingerprint in the genesis entry. A root has no link key, so its
/// proof ends at `varint(power)` whatever `link_key` says
/// (`identity.md#operations`).
pub fn add_key_proof_message(
    binding: &[u8; 32],
    key: &KeyId,
    power: u64,
    link_key: Option<&HybridPublicKey>,
) -> Vec<u8> {
    let mut m = Vec::with_capacity(32 + 32 + 9 + 1300);
    m.extend_from_slice(binding);
    m.extend_from_slice(key);
    m.extend_from_slice(&varint(power));
    match link_key {
        Some(k) if power != Power::Root.value() => m.extend_from_slice(&k.encode()),
        _ => {}
    }
    m
}

/// The proof of possession by `key` of joining with `binding` at `power`:
/// its signature, in its own algorithm, under `cardinal 2 add key`.
pub fn add_key_proof(
    key: &dyn IdentitySigner,
    binding: &[u8; 32],
    power: Power,
    link_key: Option<&HybridPublicKey>,
) -> Result<Vec<u8>, Error> {
    let m = add_key_proof_message(binding, &key.fingerprint(), power.value(), link_key);
    Ok(key.sign_ctx(ADD_KEY_CONTEXT, &m)?)
}

/// Checks an `add_key` proof by the whole key `public` of `algorithm`.
pub fn check_add_key_proof(
    binding: &[u8; 32],
    algorithm: Algorithm,
    public: &[u8],
    power: u64,
    link_key: Option<&HybridPublicKey>,
    proof: &[u8],
) -> bool {
    let key = algorithm.fingerprint(public);
    let m = add_key_proof_message(binding, &key, power, link_key);
    algorithm.verify(public, ADD_KEY_CONTEXT, &m, proof).is_ok()
}

/// An identity entry: a signed object with exactly one signature.
///
/// Or an entry held **unjudged** (D118,
/// `evolution.md#a-base-a-device-does-not-know`): a genesis whose protocol
/// record names a base this software does not know, whatever its signature
/// records hold, or an entry of such a log
/// ([`decode_unjudged`](Self::decode_unjudged)). Its signature is not
/// checked, its ops are not read, and it counts for nothing: it is kept,
/// and judged once the software knows its base.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityEntry {
    signed: SignedObject,
    identity: Option<EntryId>,
    parents: Vec<EntryId>,
    ops: Vec<IdentityOp>,
    protocol: Option<Protocol>,
    unjudged: bool,
}

impl IdentityEntry {
    /// Decodes and checks an entry: kind 2, exactly one valid signature,
    /// at most 64 KiB, and the field shapes of `identity.md#entries`.
    /// Whether the entry is *valid* in its log is decided by evaluation.
    ///
    /// The body, and a genesis's protocol record, are read first: a genesis
    /// that names a base this software does not know is held unjudged,
    /// whatever its signature records hold (D118). Anything else whose
    /// signature records are not suite 1's is malformed.
    pub fn decode(bytes: &[u8]) -> Result<IdentityEntry, Error> {
        Self::from_signed(SignedObject::decode_any_suite(bytes)?)
    }

    /// Reads an entry of a log held unjudged, one whose genesis names a
    /// base this software does not know: its kind, its identity and its
    /// parents, whatever its signature records hold. Nothing else of it is
    /// read or checked: the signed-object frame and the log's frame (each
    /// parent once), and none of this base's sizes, since a later base's
    /// entries may be larger (D176). Only such a log takes one
    /// ([`IdentityLog::insert`](crate::IdentityLog::insert)).
    pub fn decode_unjudged(bytes: &[u8]) -> Result<IdentityEntry, Error> {
        let signed = SignedObject::decode_any_suite(bytes)?;
        let r = signed.inner();
        if r.kind()? != Kind::Core(IDENTITY_ENTRY) {
            return Err(Error::Malformed("not an identity entry"));
        }
        let identity: EntryId = r.bytes_n(1)?;
        let parents = list32(r, 2)?;
        if parents.is_empty() {
            return Err(Error::Malformed("a non-genesis entry has parents"));
        }
        if repeats(&parents) {
            return Err(Error::Malformed("repeated parent"));
        }
        Ok(IdentityEntry {
            identity: Some(identity),
            parents,
            ops: Vec::new(),
            protocol: None,
            unjudged: true,
            signed,
        })
    }

    /// Whether this entry is held unjudged (D118): see [`IdentityEntry`].
    pub fn is_unjudged(&self) -> bool {
        self.unjudged
    }

    /// Checks a signed object as an identity entry (see [`decode`](Self::decode)).
    pub fn from_signed(signed: SignedObject) -> Result<IdentityEntry, Error> {
        let r = signed.inner();
        if r.kind()? != Kind::Core(IDENTITY_ENTRY) {
            return Err(Error::Malformed("not an identity entry"));
        }
        // A genesis names its base before anything that base decides: its
        // signatures, their lengths, and how its ops are written (D118).
        // No genesis is implicit: one with no protocol record is
        // malformed, in a draft and after the freeze
        // (`evolution.md#declaring-what-you-speak`).
        if !r.contains(1) {
            let p = r
                .opt_record(5)?
                .ok_or(Error::Malformed("a genesis names its protocol"))?;
            // its base first; under this base, an identity's protocol
            // record names no suite (D153)
            let protocol = Protocol::of_identity(p)?;
            if !protocol.is_known() {
                return Ok(IdentityEntry {
                    signed,
                    identity: None,
                    parents: Vec::new(),
                    ops: Vec::new(),
                    protocol: Some(protocol),
                    unjudged: true,
                });
            }
        }
        // This base's bound: the signed object as encoded, signatures
        // included, at most 65,536 bytes (D171). Not of a genesis of a
        // base this software does not know, above.
        if signed.encode().len() > MAX_ENTRY_SIZE {
            return Err(Error::TooLarge);
        }
        if signed.is_other_suite() {
            return Err(Error::Malformed("a signature record of another suite"));
        }
        if signed.signatures().len() != 1 {
            return Err(Error::Malformed("an entry has exactly one signature"));
        }
        // The signature record names its key by fingerprint: it is checked
        // once the key is found, in the `add_key` that added it, in the
        // entry's causal past, or in the entry itself
        // (`identity.md#keys-named-by-fingerprint`; IdentityLog's gate).
        let identity: Option<EntryId> = r.opt_bytes_n(1)?;
        let parents = list32(r, 2)?;
        // Field 4 is reserved: never written, and read as any unknown key
        // is (encoding.md#unknown-fields), kept as it was signed.
        match identity {
            None if r.contains(2) => {
                return Err(Error::Malformed("genesis has no parents"));
            }
            Some(_) if parents.is_empty() => {
                return Err(Error::Malformed("a non-genesis entry has parents"));
            }
            Some(_) if r.contains(5) => {
                return Err(Error::Malformed("protocol is genesis only"));
            }
            _ => {}
        }
        if repeats(&parents) {
            return Err(Error::Malformed("repeated parent"));
        }
        // always there, empty where there is nothing to say: absent is not
        // empty (`identity.md#entries`)
        let ops = r
            .list(3)?
            .iter()
            .map(|v| {
                v.as_record()
                    .cloned()
                    .map(IdentityOp::from_record)
                    .ok_or(Error::Malformed("an op is a record"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let protocol = match r.opt_record(5)? {
            Some(p) => Some(Protocol::of_identity(p)?),
            None => None,
        };
        Ok(IdentityEntry {
            signed,
            identity,
            parents,
            ops,
            protocol,
            unjudged: false,
        })
    }

    /// The entry id: the id of the signed object.
    pub fn id(&self) -> EntryId {
        self.signed.id()
    }

    /// The identity this entry belongs to: field 1, or its own id for the
    /// genesis entry.
    pub fn identity(&self) -> EntryId {
        self.identity.unwrap_or_else(|| self.id())
    }

    /// Whether this is a genesis entry.
    pub fn is_genesis(&self) -> bool {
        self.identity.is_none()
    }

    /// The parents.
    pub fn parents(&self) -> &[EntryId] {
        &self.parents
    }

    /// The ops, in order.
    pub fn ops(&self) -> &[IdentityOp] {
        &self.ops
    }

    /// The protocol record (genesis only).
    pub fn protocol(&self) -> Option<&Protocol> {
        self.protocol.as_ref()
    }

    /// The signing key's fingerprint. An entry held unjudged may have none
    /// of 32 bytes: then 32 zero bytes, which name no key.
    pub fn signer(&self) -> KeyId {
        self.signed.signatures().first().map_or([0; 32], |s| s.key)
    }

    /// Whether its one signature verifies by the whole key `public` of
    /// `algorithm`, which its signature record names by fingerprint.
    pub fn verifies_by(&self, algorithm: Algorithm, public: &[u8]) -> bool {
        self.signed.signatures().len() == 1
            && cardinal_crypto::verify_identity_signature(
                &self.signed,
                &self.signed.signatures()[0],
                algorithm,
                public,
            )
            .is_ok()
    }

    /// The whole keys this entry names, with their algorithms: each
    /// `add_key`'s and each `recover`'s new root, by fingerprint.
    pub fn keys_named(&self) -> impl Iterator<Item = (KeyId, [u8; 32], &[u8])> {
        self.ops.iter().filter_map(|op| match op.body() {
            OpBody::AddKey {
                key,
                public,
                algorithm,
                ..
            } => Some((*key, *algorithm, public.as_slice())),
            OpBody::Recover {
                root, root_public, ..
            } => Some((*root, Algorithm::Root1.id(), root_public.as_slice())),
            _ => None,
        })
    }

    /// The signed object.
    pub fn signed(&self) -> &SignedObject {
        &self.signed
    }

    /// The inner record, with any unknown fields.
    pub fn record(&self) -> &Record {
        self.signed.inner()
    }

    /// The encoding of the signed object.
    pub fn encode(&self) -> Vec<u8> {
        self.signed.encode()
    }
}

/// Builds and signs an identity entry.
#[derive(Clone, Debug, Default)]
pub struct EntryBuilder {
    identity: Option<EntryId>,
    parents: Vec<EntryId>,
    ops: Vec<IdentityOp>,
    protocol: Option<Protocol>,
    extra: Record,
}

impl EntryBuilder {
    /// A genesis entry speaking `protocol`.
    pub fn genesis(protocol: Protocol) -> EntryBuilder {
        EntryBuilder {
            protocol: Some(protocol),
            ..EntryBuilder::default()
        }
    }

    /// An entry of `identity` following `parents`.
    pub fn new(identity: EntryId, parents: &[EntryId]) -> EntryBuilder {
        let mut parents = parents.to_vec();
        parents.sort_unstable();
        parents.dedup();
        EntryBuilder {
            identity: Some(identity),
            parents,
            ..EntryBuilder::default()
        }
    }

    /// Appends an op.
    pub fn op(mut self, op: IdentityOp) -> EntryBuilder {
        self.ops.push(op);
        self
    }

    /// Adds a field this implementation does not define (for tests of
    /// unknown-field preservation).
    pub fn extra_field(mut self, key: u64, value: impl Into<Value>) -> EntryBuilder {
        self.extra.insert(key, value);
        self
    }

    /// The inner record.
    pub fn record(&self) -> Record {
        self.extra
            .clone()
            .with(0, IDENTITY_ENTRY as u32)
            .with_opt(1, self.identity)
            .with_opt(
                2,
                (!self.parents.is_empty())
                    .then(|| Value::list(self.parents.iter().map(|p| Value::from(*p)))),
            )
            .with(3, Value::list(self.ops.iter().map(|o| o.record.clone())))
            .with_opt(5, self.protocol.as_ref().map(Protocol::to_record))
    }

    /// Signs the entry with `key`, under `cardinal 2 object` over its id.
    pub fn sign(self, key: &dyn IdentitySigner) -> Result<IdentityEntry, Error> {
        let mut obj = SignedObject::new(self.record());
        cardinal_crypto::sign_identity_object(&mut obj, key)?;
        IdentityEntry::from_signed(obj)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[allow(unused_imports)]
    use cardinal_crypto::suite::{Algorithm, IdentitySigner};
    #[allow(unused_imports)]
    use cardinal_crypto::{DeviceKey, RootKey};

    #[test]
    fn round_trip_preserves_unknown_fields() {
        let root = DeviceKey::from_seed(&[1; 32]);
        let op = Record::new()
            .with(0, 2u32)
            .with(1, [5u8; 32])
            .with(9, "later");
        let e = EntryBuilder::new([7; 32], &[[3; 32], [2; 32]])
            .op(IdentityOp::from_record(op.clone()))
            .op(IdentityOp::from_record(Record::new().with(0, 77u32)))
            .op(IdentityOp::from_record(Record::new().with(0, [9u8; 32])))
            .extra_field(12, "future")
            .sign(&root)
            .unwrap();
        let bytes = e.encode();
        let back = IdentityEntry::decode(&bytes).unwrap();
        assert_eq!(back, e);
        assert_eq!(back.encode(), bytes);
        assert_eq!(back.parents(), &[[2; 32], [3; 32]]);
        assert_eq!(back.ops()[0].record(), &op);
        assert_eq!(back.ops()[0].body(), &OpBody::RemoveKey { key: [5; 32] });
        assert_eq!(back.ops()[1].body(), &OpBody::Malformed);
        // what an extension op would have been is no op (D104)
        assert_eq!(back.ops()[2].body(), &OpBody::Malformed);
        assert_eq!(back.record().text(12).unwrap(), "future");
        assert_eq!(back.signer(), root.fingerprint());
        assert_eq!(back.identity(), [7; 32]);
    }

    #[test]
    fn field_4_is_reserved() {
        // Identity entries carry no time. One that carries field 4 is an
        // entry with a key this implementation does not know: read, and
        // kept as it was signed (encoding.md#unknown-fields).
        let root = DeviceKey::from_seed(&[1; 32]);
        let with = EntryBuilder::new([7; 32], &[[3; 32]])
            .extra_field(4, 1_700_000_000u64)
            .sign(&root)
            .unwrap();
        let back = IdentityEntry::decode(&with.encode()).unwrap();
        assert_eq!(back, with);
        assert_eq!(back.record().uint(4).unwrap(), 1_700_000_000);
        let without = EntryBuilder::new([7; 32], &[[3; 32]]).sign(&root).unwrap();
        assert!(!without.record().contains(4));
        assert_ne!(without.id(), with.id());
    }

    #[test]
    fn rejects_bad_shapes() {
        let k = DeviceKey::from_seed(&[1; 32]);
        // a tampered signature: read, and it does not verify by its key,
        // which the log finds by its fingerprint
        let e = EntryBuilder::genesis(Protocol::draft()).sign(&k).unwrap();
        assert_eq!(e.signer(), k.fingerprint());
        assert!(e.verifies_by(Algorithm::MlDsa44, k.public_key()));
        let mut bytes = e.encode();
        let n = bytes.len();
        bytes[n - 1] ^= 1;
        let tampered = IdentityEntry::decode(&bytes).unwrap();
        assert!(!tampered.verifies_by(Algorithm::MlDsa44, k.public_key()));
        // nor by another key, nor as another algorithm
        let other = DeviceKey::from_seed(&[2; 32]);
        assert!(!e.verifies_by(Algorithm::MlDsa44, other.public_key()));
        assert!(!e.verifies_by(Algorithm::Root1, k.public_key()));
        // two signatures
        let mut obj = e.signed().clone();
        obj.sign_with(&[k.fingerprint(), other.fingerprint()], |_, _| {
            vec![0; 2420]
        });
        assert!(IdentityEntry::from_signed(obj).is_err());
        // the same body signed by another key is another entry
        let mut obj = e.signed().clone();
        cardinal_crypto::sign_identity_object(&mut obj, &other).unwrap();
        let theirs = IdentityEntry::from_signed(obj).unwrap();
        assert_ne!(theirs.id(), e.id());
        assert_eq!(theirs.signer(), other.fingerprint());
        // a signature made for one does not pass on the other
        let mut obj = e.signed().clone();
        let mine = obj.signatures()[0].signature.clone();
        obj.sign_with(&[other.fingerprint()], |_, _| mine.clone());
        let passed_off = IdentityEntry::from_signed(obj).unwrap();
        assert!(!passed_off.verifies_by(Algorithm::MlDsa44, other.public_key()));
        // a non-genesis entry without parents
        assert!(EntryBuilder::new([1; 32], &[]).sign(&k).is_err());
        // no ops is an empty list, and an entry without the list is
        // malformed
        let later = EntryBuilder::new([1; 32], &[[3; 32]]).record();
        let signed = |r: Record| {
            let mut obj = SignedObject::new(r);
            cardinal_crypto::sign_identity_object(&mut obj, &k).unwrap();
            IdentityEntry::from_signed(obj)
        };
        assert!(later.list(3).unwrap().is_empty() && signed(later.clone()).is_ok());
        let mut without = later;
        without.remove(3);
        assert!(signed(without).is_err());
    }

    /// D171: an op missing a field its row gives, unless the row says when
    /// it is absent, or with a field of another type, is not written as
    /// its table says: `set_recovery`'s threshold and delay, and every
    /// list, included. A policy with no data recovery leaves field 5 out
    /// and field 6 out or empty; a field 5 present and empty is malformed.
    #[test]
    fn an_op_missing_a_field_its_row_gives_is_malformed() {
        let read = |r: Record| IdentityOp::from_record(r).body().clone();
        let malformed = |r: Record| read(r) == OpBody::Malformed;
        let policy = IdentityOp::set_recovery_unguarded(None, None)
            .record()
            .clone();
        assert!(!malformed(policy.clone()));
        let without = |r: &Record, k: u64| {
            let mut r = r.clone();
            r.remove(k);
            r
        };
        // threshold and delay: absent is not 0
        assert!(malformed(without(&policy, 2)));
        assert!(malformed(without(&policy, 3)));
        assert!(malformed(policy.clone().with(2, "two")));
        // the lists of commitments and records, empty where none
        assert!(malformed(without(&policy, 1)));
        assert!(malformed(without(&policy, 4)));
        // field 6 out or empty with no field 5
        assert!(!malformed(policy.clone().with(6, Value::List(Vec::new()))));
        // a field 5 present and empty
        assert!(malformed(policy.clone().with(5, Record::new())));
        assert!(malformed(policy.clone().with(5, Vec::<u8>::new())));
        // a guardian key with no field 6
        let g = cardinal_crypto::HybridKeyPair::from_seed(&[3; 32]);
        let keyed = policy.clone().with(5, g.public_key().to_record());
        assert!(malformed(keyed.clone()));
        assert!(!malformed(keyed.with(6, Value::List(Vec::new()))));
        // set_encryption_key's lists
        let sek = IdentityOp::set_encryption_key(g.public_key(), &[], &[], &[])
            .record()
            .clone();
        assert!(!malformed(sek.clone()));
        for k in [2, 3, 4] {
            assert!(malformed(without(&sek, k)), "field {k}");
        }
        assert!(malformed(sek.with(4, 7u32)));
        // wrap's list, and recover's keys to keep
        assert!(malformed(Record::new().with(0, 4u32)));
        let rec = IdentityOp::recover(&[1; 64], &[], g.public_key(), [2; 32], g.public_key())
            .record()
            .clone();
        assert!(!malformed(rec.clone()));
        assert!(malformed(without(&rec, 2)));
    }

    /// D179: a policy names at most 32 guardians; one naming more is not
    /// written as its table says.
    #[test]
    fn a_policy_names_at_most_32_guardians() {
        let g = cardinal_crypto::HybridKeyPair::from_seed(&[3; 32]);
        let record = cardinal_crypto::seal(g.public_key(), b"r", b"x");
        let policy = |n: usize| {
            IdentityOp::set_recovery(
                &vec![[1; 32]; n],
                n as u64,
                0,
                &vec![record.clone(); n],
                None,
                &[],
                None,
                None,
            )
        };
        assert!(matches!(policy(32).body(), OpBody::SetRecovery { .. }));
        assert_eq!(policy(33).body(), &OpBody::Malformed);
    }

    /// D171: each parent at most once, in any order; and the 64 KiB bound
    /// is the signed object as encoded, signatures included.
    #[test]
    fn parents_in_any_order_each_once_and_the_bound_is_the_signed_object() {
        let k = DeviceKey::from_seed(&[1; 32]);
        let signed = |parents: Vec<[u8; 32]>, pad: usize| {
            let body = Record::new()
                .with(0, IDENTITY_ENTRY as u32)
                .with(1, [7u8; 32])
                .with(2, Value::list(parents.into_iter().map(Value::from)))
                .with(3, Value::List(Vec::new()))
                .with(9, vec![0u8; pad]);
            let mut obj = SignedObject::new(body);
            cardinal_crypto::sign_identity_object(&mut obj, &k).unwrap();
            obj
        };
        let e = IdentityEntry::from_signed(signed(vec![[3; 32], [2; 32]], 0)).unwrap();
        assert_eq!(e.parents(), &[[3; 32], [2; 32]]);
        let twice = signed(vec![[3; 32], [2; 32], [3; 32]], 0);
        assert!(IdentityEntry::from_signed(twice.clone()).is_err());
        assert!(IdentityEntry::decode_unjudged(&twice.encode()).is_err());
        // padded to exactly 65,536 bytes as encoded, then one more
        let base = signed(vec![[3; 32]], 1000).encode().len();
        let mut pad = 1000 + MAX_ENTRY_SIZE - base;
        while signed(vec![[3; 32]], pad).encode().len() > MAX_ENTRY_SIZE {
            pad -= 1;
        }
        let at = signed(vec![[3; 32]], pad);
        assert_eq!(at.encode().len(), MAX_ENTRY_SIZE);
        assert!(IdentityEntry::from_signed(at).is_ok());
        let over = signed(vec![[3; 32]], pad + 1);
        assert!(over.encode().len() > MAX_ENTRY_SIZE);
        assert_eq!(
            IdentityEntry::from_signed(over.clone()),
            Err(Error::TooLarge)
        );
        // of a log held unjudged, none of this base's sizes (D176)
        assert!(IdentityEntry::decode_unjudged(&over.encode()).is_ok());
    }

    #[test]
    fn proof_of_possession() {
        let k = DeviceKey::from_seed(&[4; 32]);
        let p = add_key_proof(&k, &[1; 32], Power::Admin, None).unwrap();
        let check = |b: &[u8; 32], power, p: &[u8]| {
            check_add_key_proof(b, Algorithm::MlDsa44, k.public_key(), power, None, p)
        };
        assert!(check(&[1; 32], 2, &p));
        assert!(!check(&[1; 32], 1, &p));
        assert!(!check(&[2; 32], 2, &p));
        // as another algorithm, or by another key, it is no proof
        assert!(!check_add_key_proof(
            &[1; 32],
            Algorithm::Root1,
            k.public_key(),
            2,
            None,
            &p
        ));
        let other = DeviceKey::from_seed(&[5; 32]);
        assert!(!check_add_key_proof(
            &[1; 32],
            Algorithm::MlDsa44,
            other.public_key(),
            2,
            None,
            &p
        ));
    }

    /// D195 #5: the proof is signed under the context `cardinal 2 add key`,
    /// over `binding || fingerprint(key) || varint(power) || link key`; a
    /// signature of the same message under another context is no proof.
    #[test]
    fn the_proof_is_signed_under_its_context() {
        let k = DeviceKey::from_seed(&[4; 32]);
        let m = add_key_proof_message(&[1; 32], &k.fingerprint(), 2, None);
        let mut expect = [1u8; 32].to_vec();
        expect.extend_from_slice(&k.fingerprint());
        expect.push(2);
        assert_eq!(m, expect);
        let p = add_key_proof(&k, &[1; 32], Power::Admin, None).unwrap();
        assert!(Algorithm::MlDsa44
            .verify(k.public_key(), b"cardinal 2 add key", &m, &p)
            .is_ok());
        let other = k.sign(b"cardinal 2 object", &m).unwrap();
        assert!(!check_add_key_proof(
            &[1; 32],
            Algorithm::MlDsa44,
            k.public_key(),
            2,
            None,
            &other
        ));
    }

    /// D183, D195 #3, D200: an `add_key` of a device or admin key names its
    /// algorithm in field 7, a root's names none; a key of the wrong length,
    /// or weak, is not written as the table says; a root's Ed25519 half of
    /// small order likewise; an algorithm this software does not have is
    /// read, to hold the log unjudged.
    #[test]
    fn add_key_names_its_algorithm_and_refuses_weak_keys() {
        let k = DeviceKey::from_seed(&[4; 32]);
        let link = cardinal_crypto::HybridKeyPair::from_seed(&[1; 32]);
        let add = |public: &[u8], power: u64, alg: Option<[u8; 32]>| {
            let r = Record::new()
                .with(0, 1u32)
                .with(1, public.to_vec())
                .with(2, power)
                .with_opt(3, (power != 3).then(|| link.public_key().to_record()))
                .with_opt(6, (power == 3).then(|| link.public_key().to_record()))
                .with_opt(7, alg);
            IdentityOp::from_record(r)
        };
        let ml = Some(Algorithm::MlDsa44.id());
        assert!(matches!(
            add(k.public_key(), 1, ml).body(),
            OpBody::AddKey { key, .. } if *key == k.fingerprint()
        ));
        assert_eq!(add(k.public_key(), 1, None).body(), &OpBody::Malformed);
        assert_eq!(
            add(&k.public_key()[..1311], 2, ml).body(),
            &OpBody::Malformed
        );
        let mut weak = k.public_key().to_vec();
        weak[32..].fill(0);
        assert_eq!(add(&weak, 1, ml).body(), &OpBody::Malformed);
        // a device key may not be of the root's algorithm
        let root = [7u8; 64];
        assert_eq!(
            add(&root, 1, Some(Algorithm::Root1.id())).body(),
            &OpBody::Malformed
        );
        // a root names no algorithm, and is 64 bytes, its Ed25519 half not
        // of small order
        assert!(matches!(add(&root, 3, None).body(), OpBody::AddKey { .. }));
        assert_eq!(add(&root, 3, ml).body(), &OpBody::Malformed);
        assert_eq!(add(&root[..63], 3, None).body(), &OpBody::Malformed);
        let mut small = root;
        small[32..].fill(0);
        small[32] = 1;
        assert_eq!(add(&small, 3, None).body(), &OpBody::Malformed);
        // an algorithm this software does not have is read, not refused
        let unknown = [9u8; 32];
        assert!(matches!(
            add(&[1; 2000], 1, Some(unknown)).body(),
            OpBody::AddKey { algorithm, .. } if *algorithm == unknown
        ));
    }
}
