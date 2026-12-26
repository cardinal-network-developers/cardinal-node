//! Space entries (kind 4), their ops, and sealed entries (kind 3)
//! (`spaces.md#entries-and-sealed-entries`, `spaces.md#control-operations`,
//! `state.md#operations`).
//!
//! Like identity entries, a space entry is kept as its signed object and
//! each op as its record, so unknown fields survive and ids never change.

use std::sync::{Arc, OnceLock};

use cardinal_crypto::aead::{xchacha20poly1305_decrypt, xchacha20poly1305_encrypt};
use cardinal_crypto::{keyed_hash, verify_signature_of, HybridPublicKey, Sealed, SigningKey};
use cardinal_encoding::kind::{SEALED_ENTRY, SPACE_ENTRY};
use cardinal_encoding::{varint, Kind, Record, SignedObject, Value};
use cardinal_identity::{EntryId, KeyId};

use crate::epoch::{EpochId, EpochKey, Keyring};
use crate::Error;

/// A sealed entry MUST NOT exceed 256 KiB.
pub const MAX_SEALED_SIZE: usize = 256 * 1024;

/// A space id: the entry id of the genesis entry.
pub type SpaceId = [u8; 32];
/// An identity id.
pub type IdentityId = [u8; 32];
/// A node id.
pub type NodeId = [u8; 16];

/// The reader role: reads, and writes its own reach node, `keep` and `leave`.
pub const READER: u64 = 0;
/// The writer role: also writes application ops, and `rotate`.
pub const WRITER: u64 = 1;
/// The admin role: also adds readers, writers and admins.
pub const ADMIN: u64 = 2;
/// The owner role: also succeeds the space.
/// Only a genesis gives it, and only to its own author.
pub const OWNER: u64 = 3;

/// The id of the node an entry's `create` op makes: the first 16 bytes of
/// `BLAKE3(entry id || varint(i))`, where `i` is the op's position.
pub fn derived_id(entry: &EntryId, index: usize) -> [u8; 16] {
    let mut h = blake3::Hasher::new();
    h.update(entry);
    h.update(&varint(index as u64));
    h.finalize().as_bytes()[..16].try_into().expect("16 bytes")
}

/// A profile: a core profile number or a 32-byte schema hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Profile {
    /// A core profile (1 account, 2 files, 3 relationship, 4 group; 5, public,
    /// is retired; 6 journal).
    Core(u64),
    /// An application profile, named by the hash of its schema.
    Named([u8; 32]),
}

impl Profile {
    /// The account profile.
    pub const ACCOUNT: Profile = Profile::Core(1);
    /// The files profile.
    pub const FILES: Profile = Profile::Core(2);
    /// The relationship profile.
    pub const RELATIONSHIP: Profile = Profile::Core(3);
    /// The journal profile (`profiles.md#journal`, D235).
    pub const JOURNAL: Profile = Profile::Core(6);

    fn to_value(self) -> Value {
        match self {
            Profile::Core(n) => Value::from(n as u32),
            Profile::Named(h) => Value::from(h),
        }
    }

    fn from_value(v: &Value) -> Option<Profile> {
        match Kind::from_value(v)? {
            Kind::Core(n) => Some(Profile::Core(n)),
            Kind::Named(h) => Some(Profile::Named(h)),
        }
    }
}

/// A node kind: a profile-local uint or a 32-byte name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum NodeKind {
    /// A profile-local kind.
    Uint(u64),
    /// A named kind.
    Named([u8; 32]),
}

impl NodeKind {
    /// The value form.
    pub fn to_value(self) -> Value {
        match self {
            NodeKind::Uint(n) => Value::Int(
                cardinal_encoding::Int::from_u64(n).unwrap_or(cardinal_encoding::Int::MAX),
            ),
            NodeKind::Named(h) => Value::from(h),
        }
    }

    pub(crate) fn from_value(v: &Value) -> Option<NodeKind> {
        match Kind::from_value(v)? {
            Kind::Core(n) => Some(NodeKind::Uint(n)),
            Kind::Named(h) => Some(NodeKind::Named(h)),
        }
    }
}

/// What a successor's `start` says of the space it succeeds
/// (`spaces.md#the-successor`): fields 3, 4, 6, 8 and 9. Field 7, the old
/// space's keys, is retired (D106): one written before is read as any
/// unknown field, and members added to a successor read only it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Succession {
    /// 3: the space this one succeeds.
    pub succeeds: Option<SpaceId>,
    /// 4: the initial state, a blob reference to a canonical state.
    pub initial_state: Option<Record>,
    /// 6: the cut, entries of the space this one succeeds.
    pub cut: Vec<EntryId>,
    /// 8: the identity logs the state at the cut was judged with: for each
    /// identity, the heads its writer held.
    pub judged_with: Vec<(IdentityId, Vec<EntryId>)>,
    /// 9: a fresh start: nothing the successor does not carry is to follow.
    pub fresh_start: bool,
}

/// The typed reading of a space op.
#[derive(Clone, Debug, PartialEq)]
pub enum SpaceOpBody {
    /// 1 `start` (genesis only, and exactly one).
    ///
    /// Field 2, the policy, is retired (D111: every member reads a space's
    /// whole history): a `start` written before with one means what it
    /// would without it, whatever it held, and none is written.
    Start {
        /// The profile.
        profile: Profile,
        /// 5: the protocol record
        /// (`evolution.md#declaring-what-you-speak`). Every genesis names
        /// its base: a `start` with none is no `start`, and a genesis
        /// without one is malformed.
        protocol: Record,
        /// Where the space comes from, if it succeeds another.
        succession: Box<Succession>,
    },
    /// 2 `add_member`.
    AddMember {
        /// The member identity.
        identity: IdentityId,
        /// Role 0 reader .. 3 owner.
        role: u64,
        /// The identity this member acts for; display only.
        agent_of: Option<IdentityId>,
    },
    /// 4 `leave`: a member's own statement that it has stopped. It changes
    /// nothing about what is valid.
    Leave,
    /// 5 `rotate`: the keys of every epoch it supersedes.
    Rotate {
        /// `(epoch id, key)` pairs.
        previous: Vec<(EpochId, [u8; 32])>,
    },
    /// 7 `keep`.
    Keep {
        /// A signing key of the author, removed or about to be.
        key: KeyId,
        /// Entries by that key.
        entries: Vec<EntryId>,
        /// Field 3: the person has looked at this key's work in this space,
        /// as far as the device that wrote this held it
        /// (`spaces.md#after-a-loss-the-person-reviews-each-space`, D212).
        /// True or left out.
        reviewed: bool,
        /// Field 4: it keeps the listed entries alone, and nothing they
        /// build on (D338). True or left out.
        alone: bool,
        /// Field 5: entries by that key the review left out (D347), only
        /// beside field 3 true. Empty where left out. It makes nothing valid
        /// or invalid.
        left_out: Vec<EntryId>,
    },
    /// 8 `succeed`.
    Succeed {
        /// The successor space.
        successor: SpaceId,
        /// The members the successor does not name; display only. Field 3,
        /// the successor's public address, is retired (D102).
        left_out: Vec<IdentityId>,
        /// Field 4: the sealed id of the successor's genesis, so that a
        /// member who can open none of its wraps finds it in the trail and
        /// knows it was left out (D174). Required (D197).
        genesis: [u8; 32],
        /// Field 5: the new owner, where the space is handed on (D334):
        /// the owner the successor's genesis names, or `Some(None)`, the
        /// empty byte string, if it names none. `None`, left out, where the
        /// owner stays the same. Malformed if it is the writer's own id.
        new_owner: Option<Option<IdentityId>>,
    },
    /// 32 `create`.
    Create {
        /// The node kind.
        kind: NodeKind,
        /// The parent node.
        parent: NodeId,
        /// The name.
        name: String,
        /// Initial fields.
        fields: Record,
    },
    /// 33 `set` (value absent to clear).
    Set {
        /// The node.
        node: NodeId,
        /// The field key.
        key: u64,
        /// The value.
        value: Option<Value>,
        /// Written beside: it supersedes nothing
        /// (`state.md#fields-are-multi-value-registers`).
        beside: bool,
    },
    /// 34 `move`.
    Move {
        /// The node.
        node: NodeId,
        /// The new parent.
        parent: NodeId,
        /// The new name.
        name: String,
    },
    /// 35 `delete`.
    Delete {
        /// The node.
        node: NodeId,
        /// Written beside: it deletes nothing, and flags a delete conflict
        /// (`state.md#deletion-yields-to-concurrent-work`).
        beside: bool,
    },
    /// 36 `restore`.
    Restore {
        /// The node.
        node: NodeId,
    },
    /// 37 `checkpoint` (`state.md#checkpoints`): a claim about the state
    /// of the valid entries in the causal past of `frontier`.
    Checkpoint {
        /// The ids of the entries whose state this describes: the entry's
        /// own parents, when it is written as `state.md` says.
        frontier: Vec<EntryId>,
        /// `BLAKE3` of the canonical state at the frontier.
        root: Option<[u8; 32]>,
        /// A blob reference to the canonical state, as written.
        blob: Option<Record>,
    },
    /// An op this implementation does not know, or with malformed fields.
    /// Control ops (1-31), malformed ops and ops whose key 0 is not an
    /// integer, as an extension's 32-byte name once was (D104), make an
    /// entry invalid; unknown profile ops make it not accepted for state.
    Unknown {
        /// The op number, if it has one.
        number: Option<u64>,
    },
}

impl SpaceOpBody {
    /// Whether this is a control op (1-31) or an unknown op below 32.
    pub fn is_control(&self) -> bool {
        match self {
            SpaceOpBody::Unknown { number } => number.is_none_or(|n| n < 32),
            SpaceOpBody::Create { .. }
            | SpaceOpBody::Set { .. }
            | SpaceOpBody::Move { .. }
            | SpaceOpBody::Delete { .. }
            | SpaceOpBody::Restore { .. }
            | SpaceOpBody::Checkpoint { .. } => false,
            _ => true,
        }
    }
}

/// One op: its record, preserved, and the typed reading.
#[derive(Clone, Debug, PartialEq)]
pub struct SpaceOp {
    record: Record,
    body: SpaceOpBody,
}

/// The protocol record naming the zero base, 32 zero bytes, and space
/// suite 1 by its draft name: what software made to a draft writes in
/// every space's genesis (D116, D136).
pub fn draft_protocol() -> Record {
    draft_protocol_in(&cardinal_identity::suites::space_suite_1())
}

/// [`draft_protocol`] naming the space suite `suite`: whoever writes a
/// genesis chooses its suite (`suites/space-2.md#what-it-is-for`).
pub fn draft_protocol_in(suite: &[u8; 32]) -> Record {
    cardinal_identity::Protocol::draft()
        .to_record()
        .with(3, *suite)
}

/// The name of the space key of `suite` that `device`, a device's space
/// key of suite 1, stands for: the 32 bytes of the suite 1 key itself, or
/// the fingerprint of the device's suite 2 key
/// ([`cardinal_identity::suites::space_2_key_of`]). What a signature
/// record of an entry it signs in that suite names.
pub fn signer_name(suite: &[u8; 32], device: &SigningKey) -> KeyId {
    if *suite == cardinal_identity::suites::space_suite_2() {
        cardinal_identity::suites::space_2_key_of(device).fingerprint()
    } else {
        device.public_key()
    }
}

/// What a genesis names that this software does not read, so that it is
/// held unjudged (D118, D136).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Held {
    /// A base (`evolution.md#a-base-a-device-does-not-know`).
    Base([u8; 32]),
    /// A space suite, of a base this software knows
    /// (`evolution.md#a-space-suite-a-device-does-not-know`).
    Suite([u8; 32]),
}

impl Held {
    /// The error opening such a genesis gives.
    pub fn error(self) -> Error {
        match self {
            Held::Base(b) => Error::UnknownBase(b),
            Held::Suite(s) => Error::UnknownSuite(s),
        }
    }
}

fn id16(r: &Record, key: u64) -> Result<[u8; 16], Error> {
    Ok(r.bytes_n::<16>(key)?)
}

/// A list of byte strings of length `N` at `key`, which must be there: an
/// empty list is written empty, and absent is not empty (D197).
fn ids<const N: usize>(r: &Record, key: u64, what: &'static str) -> Result<Vec<[u8; N]>, Error> {
    r.list(key)?
        .iter()
        .map(|v| {
            v.as_bytes()
                .and_then(|b| <[u8; N]>::try_from(b).ok())
                .ok_or(Error::Malformed(what))
        })
        .collect()
}

/// `v` if it is strictly ascending by bytes, none twice; malformed if not.
fn ascending<T: Ord>(v: Vec<T>, what: &'static str) -> Result<Vec<T>, Error> {
    match v.windows(2).all(|w| w[0] < w[1]) {
        true => Ok(v),
        false => Err(Error::Malformed(what)),
    }
}

/// A list of `{1: epoch id, 2: key}` at `key`, which must be there.
fn epoch_keys(r: &Record, key: u64) -> Result<Vec<(EpochId, [u8; 32])>, Error> {
    let mut out = Vec::new();
    for v in r.list(key)? {
        let e = v.as_record().ok_or(Error::Malformed("epoch keys"))?;
        out.push((e.bytes_n::<16>(1)?, e.bytes_n::<32>(2)?));
    }
    Ok(out)
}

fn id_list<const N: usize>(ids: &[[u8; N]]) -> Value {
    Value::list(ids.iter().map(|x| Value::from(x.to_vec())))
}

/// The parent a `create` or a `move` holds in field 2: the sixteen bytes of
/// an id, or an unsigned integer, the **index** of a `create` earlier in
/// the same entry (`state.md#a-node-made-in-the-same-entry`). `made` turns
/// an index into the id of the node that `create` makes, or says that it
/// names nothing. Anything else names no node. The integer is read at its
/// full width, so a huge one names nothing, and does not wrap round to an
/// op that is there.
fn parent_of(r: &Record, made: &dyn Fn(u64) -> Option<NodeId>) -> Result<NodeId, Error> {
    match r.get(2) {
        Some(Value::Bytes(_)) => id16(r, 2),
        Some(v) => v
            .as_uint()
            .and_then(made)
            .ok_or(Error::Malformed("a parent that names no node")),
        None => Err(Error::Malformed("no parent")),
    }
}

/// A boolean of an op, which is true or left out: a 0 there is malformed,
/// so that each value has one encoding (`spaces.md#control-operations`).
fn flag(r: &Record, key: u64) -> Result<bool, Error> {
    match r.opt_bool(key)? {
        Some(false) => Err(Error::Malformed("a 0 where a boolean is true or left out")),
        Some(true) => Ok(true),
        None => Ok(false),
    }
}

impl SpaceOp {
    /// Reads an op record on its own. Outside an entry an index names
    /// nothing: [`SpaceEntry`] reads the ops of an entry in their places.
    pub fn from_record(record: Record) -> SpaceOp {
        SpaceOp::read(record, &|_| None)
    }

    /// Reads an op record in its place in an entry, where `made` gives the
    /// id of the node that the `create` at an index makes.
    fn read(record: Record, made: &dyn Fn(u64) -> Option<NodeId>) -> SpaceOp {
        let body = Self::parse(&record, made).unwrap_or_else(|_| SpaceOpBody::Unknown {
            number: record.get(0).and_then(|v| v.as_uint()),
        });
        SpaceOp { record, body }
    }

    fn parse(r: &Record, made: &dyn Fn(u64) -> Option<NodeId>) -> Result<SpaceOpBody, Error> {
        let Some(n) = r.get(0).and_then(|v| v.as_uint()) else {
            // no op is named but by an integer: there are no extensions
            return Ok(SpaceOpBody::Unknown { number: None });
        };
        Ok(match n {
            // fields 3, 4, 6 and 8 all there or none (D168)
            1 if [3, 4, 6, 8].iter().filter(|k| r.contains(**k)).count() % 4 != 0 => {
                return Err(Error::Malformed("some of a start's succession fields"))
            }
            1 => SpaceOpBody::Start {
                profile: r
                    .get(1)
                    .and_then(Profile::from_value)
                    .ok_or(Error::Malformed("profile"))?,
                protocol: {
                    // written as its table says, or this is no `start`:
                    // field 3, the space suite, of 32 bytes where it is
                    let p = r.record(5)?;
                    cardinal_identity::Protocol::from_record(p)
                        .map_err(|_| Error::Malformed("protocol record"))?;
                    p.opt_bytes_n::<32>(3)?;
                    p.clone()
                },
                // fields 3, 4, 6 and 8 are absent only together, in a
                // space that succeeds none (D197)
                succession: Box::new(Succession {
                    succeeds: r.opt_bytes_n(3)?,
                    initial_state: r.opt_record(4)?.cloned(),
                    // the cut, field 8's items (by identity id) and each
                    // item's entry ids strictly ascending by their bytes,
                    // which also catches one twice (D307)
                    cut: match r.contains(6) {
                        true => ascending(ids(r, 6, "cut")?, "cut")?,
                        false => Vec::new(),
                    },
                    judged_with: {
                        let mut out = Vec::new();
                        for v in r.opt_list(8)?.unwrap_or(&[]) {
                            let e = v.as_record().ok_or(Error::Malformed("judged with"))?;
                            let heads = ascending(ids(e, 2, "judged with")?, "judged with")?;
                            out.push((e.bytes_n::<32>(1)?, heads));
                        }
                        let who: Vec<IdentityId> = out.iter().map(|(w, _)| *w).collect();
                        ascending(who, "judged with")?;
                        out
                    },
                    fresh_start: flag(r, 9)?,
                }),
            },
            2 => SpaceOpBody::AddMember {
                identity: r.bytes_n(1)?,
                role: r.uint(2)?,
                agent_of: r.opt_bytes_n(3)?,
            },
            4 => SpaceOpBody::Leave,
            5 => SpaceOpBody::Rotate {
                previous: epoch_keys(r, 1)?,
            },
            7 => {
                let reviewed = flag(r, 3)?;
                // what a review left out, only in one (D347)
                if r.get(5).is_some() && !reviewed {
                    return Err(Error::Malformed("keep"));
                }
                SpaceOpBody::Keep {
                    key: r.bytes_n(1)?,
                    entries: ids(r, 2, "keep")?,
                    reviewed,
                    alone: flag(r, 4)?,
                    left_out: match r.get(5) {
                        None => Vec::new(),
                        Some(_) => ids(r, 5, "keep")?,
                    },
                }
            }
            // field 2 the empty list where it leaves out nobody, and field
            // 4 always (D197)
            8 => SpaceOpBody::Succeed {
                successor: r.bytes_n(1)?,
                left_out: ids(r, 2, "left out")?,
                genesis: r.bytes_n(4)?,
                new_owner: match r.opt_bytes(5)? {
                    None => None,
                    Some([]) => Some(None),
                    Some(_) => Some(Some(r.bytes_n(5)?)),
                },
            },
            32 => SpaceOpBody::Create {
                kind: r
                    .get(1)
                    .and_then(NodeKind::from_value)
                    .ok_or(Error::Malformed("kind"))?,
                parent: parent_of(r, made)?,
                // an empty name and empty fields are written empty (D197)
                name: r.text(3)?.to_owned(),
                fields: r.record(4)?.clone(),
            },
            33 => SpaceOpBody::Set {
                node: id16(r, 1)?,
                key: r.uint(2)?,
                value: r.get(3).cloned(),
                beside: flag(r, 4)?,
            },
            34 => SpaceOpBody::Move {
                node: id16(r, 1)?,
                parent: parent_of(r, made)?,
                name: r.text(3)?.to_owned(),
            },
            35 => SpaceOpBody::Delete {
                node: id16(r, 1)?,
                beside: flag(r, 2)?,
            },
            36 => SpaceOpBody::Restore { node: id16(r, 1)? },
            37 => {
                // It is that op only if each field it has is as its table
                // types it (`state.md#checkpoints`): the frontier, the
                // state root and the blob reference to the state.
                // Fields 2 and 3 are always there; the frontier may be left
                // out, being only the entry's parents (D203 #2).
                let frontier = match r.contains(1) {
                    true => ids::<32>(r, 1, "frontier")?,
                    false => Vec::new(),
                };
                let root = Some(r.bytes_n::<32>(2)?);
                let blob = r.record(3)?;
                crate::files::BlobRef::from_record(blob).ok_or(Error::Malformed("state blob"))?;
                let blob = Some(blob.clone());
                SpaceOpBody::Checkpoint {
                    frontier,
                    root,
                    blob,
                }
            }
            n => SpaceOpBody::Unknown { number: Some(n) },
        })
    }

    /// The record, as written.
    pub fn record(&self) -> &Record {
        &self.record
    }

    /// The typed reading.
    pub fn body(&self) -> &SpaceOpBody {
        &self.body
    }

    /// `start`, naming the zero base: software made to a draft names it in
    /// every genesis it writes, and never leaves the protocol record out
    /// (`evolution.md#the-base-is-frozen`, D116).
    pub fn start(profile: Profile) -> SpaceOp {
        SpaceOp::from_record(
            Record::new()
                .with(0, 1u32)
                .with(1, profile.to_value())
                .with(5, draft_protocol()),
        )
    }

    /// `start` of a space that succeeds another, or that declares its
    /// protocol: every field of the op. A fresh start that is not one is
    /// left out, and so are the cut and the logs judged with where the
    /// space succeeds none; where it succeeds one they are written even
    /// empty, since fields 3, 4, 6 and 8 are all there or none is (D168).
    /// What this software writes names the zero base ([`draft_protocol`]).
    pub fn start_with(profile: Profile, protocol: Record, from: &Succession) -> SpaceOp {
        let judged = from.judged_with.iter().map(|(who, heads)| {
            Record::new()
                .with(1, *who)
                .with(2, id_list(heads.as_slice()))
        });
        SpaceOp::from_record(
            Record::new()
                .with(0, 1u32)
                .with(1, profile.to_value())
                .with_opt(3, from.succeeds)
                .with_opt(4, from.initial_state.clone())
                .with(5, protocol)
                .with_opt(
                    6,
                    (from.succeeds.is_some() || !from.cut.is_empty()).then(|| id_list(&from.cut)),
                )
                .with_opt(
                    8,
                    (from.succeeds.is_some() || !from.judged_with.is_empty())
                        .then(|| Value::list(judged)),
                )
                .with_opt(9, from.fresh_start.then_some(true)),
        )
    }

    /// `add_member`.
    pub fn add_member(identity: IdentityId, role: u64) -> SpaceOp {
        SpaceOp::from_record(
            Record::new()
                .with(0, 2u32)
                .with(1, identity)
                .with(2, role as u32),
        )
    }

    /// `add_member` of an agent: a member that acts for `agent_of`
    /// (`apps.md#agents-normative-where-marked`).
    pub fn add_agent(identity: IdentityId, role: u64, agent_of: IdentityId) -> SpaceOp {
        SpaceOp::from_record(
            Record::new()
                .with(0, 2u32)
                .with(1, identity)
                .with(2, role as u32)
                .with(3, agent_of),
        )
    }

    /// `leave`.
    pub fn leave() -> SpaceOp {
        SpaceOp::from_record(Record::new().with(0, 4u32))
    }

    /// `rotate`, carrying superseded epoch keys.
    pub fn rotate(previous: &[&EpochKey]) -> SpaceOp {
        SpaceOp::from_record(
            Record::new().with(0, 5u32).with(
                1,
                Value::list(
                    previous
                        .iter()
                        .map(|k| Record::new().with(1, k.id()).with(2, *k.bytes())),
                ),
            ),
        )
    }

    /// `keep`.
    pub fn keep(key: KeyId, entries: &[EntryId]) -> SpaceOp {
        SpaceOp::keep_as(key, entries, false)
    }

    /// `keep`, marked reviewed (field 3) where `reviewed`: written once the
    /// person has looked at this key's work in the space, even where it
    /// keeps none (`spaces.md#after-a-loss-the-person-reviews-each-space`).
    pub fn keep_as(key: KeyId, entries: &[EntryId], reviewed: bool) -> SpaceOp {
        SpaceOp::from_record(
            Record::new()
                .with(0, 7u32)
                .with(1, key)
                .with(2, Value::list(entries.iter().map(|e| Value::from(*e))))
                .with_opt(3, reviewed.then_some(true)),
        )
    }

    /// `keep` marked reviewed that names what the review left out (field 5,
    /// D347), which is left out itself where there is none.
    pub fn keep_reviewed(key: KeyId, entries: &[EntryId], left_out: &[EntryId]) -> SpaceOp {
        let list = |xs: &[EntryId]| Value::list(xs.iter().map(|e| Value::from(*e)));
        SpaceOp::from_record(
            Record::new()
                .with(0, 7u32)
                .with(1, key)
                .with(2, list(entries))
                .with(3, true)
                .with_opt(5, (!left_out.is_empty()).then(|| list(left_out))),
        )
    }

    /// `keep` of the entries listed alone (field 4): what others rest on,
    /// kept unasked, vouches for nothing the key wrote before it (D338).
    pub fn keep_alone(key: KeyId, entries: &[EntryId]) -> SpaceOp {
        SpaceOp::from_record(
            Record::new()
                .with(0, 7u32)
                .with(1, key)
                .with(2, Value::list(entries.iter().map(|e| Value::from(*e))))
                .with(4, true),
        )
    }

    /// `succeed`, saying who the successor leaves out (the empty list
    /// where nobody), and naming the sealed id of the successor's genesis
    /// (field 4, D174). Every field is written (D197).
    pub fn succeed_naming(
        successor: SpaceId,
        left_out: &[IdentityId],
        genesis: [u8; 32],
    ) -> SpaceOp {
        SpaceOp::from_record(
            Record::new()
                .with(0, 8u32)
                .with(1, successor)
                .with(2, id_list(left_out))
                .with(4, genesis),
        )
    }

    /// [`succeed_naming`](Self::succeed_naming) that hands the space on to
    /// `new_owner`, the owner the successor's genesis names, or to nobody
    /// where it names none (field 5, D334).
    pub fn hand_on_naming(
        successor: SpaceId,
        left_out: &[IdentityId],
        genesis: [u8; 32],
        new_owner: Option<IdentityId>,
    ) -> SpaceOp {
        let plain = SpaceOp::succeed_naming(successor, left_out, genesis);
        let owner = new_owner.map(|o| o.to_vec()).unwrap_or_default();
        SpaceOp::from_record(plain.record().clone().with(5, owner))
    }

    /// `create`. Field 5, the ids a node posted again had had, is retired
    /// (D106): never written.
    pub fn create(kind: NodeKind, parent: NodeId, name: &str, fields: Record) -> SpaceOp {
        SpaceOp::from_record(
            Record::new()
                .with(0, 32u32)
                .with(1, kind.to_value())
                .with(2, parent)
                .with(3, name)
                .with(4, fields),
        )
    }

    /// `create` of a node under one that an earlier op of the same entry
    /// creates: `index` is that op's place in the entry's op list, counting
    /// every op from 0 (`state.md#a-node-made-in-the-same-entry`). The op
    /// means nothing outside an entry: it is read, and the index turned
    /// into the parent's id, when the entry is built or taken.
    pub fn create_under(kind: NodeKind, index: u32, name: &str, fields: Record) -> SpaceOp {
        SpaceOp::from_record(
            Record::new()
                .with(0, 32u32)
                .with(1, kind.to_value())
                .with(2, index)
                .with(3, name)
                .with(4, fields),
        )
    }

    /// `move` of a node under one that an earlier op of the same entry
    /// creates, by that op's index.
    pub fn mv_under(node: NodeId, index: u32, name: &str) -> SpaceOp {
        SpaceOp::from_record(
            Record::new()
                .with(0, 34u32)
                .with(1, node)
                .with(2, index)
                .with(3, name),
        )
    }

    /// This `create` or `move` with another parent: a node, or the index
    /// of an earlier `create` in the entry the op is to go in. For a writer
    /// that knows where an op will stand only once it has cut its ops into
    /// entries.
    pub fn with_parent(&self, parent: impl Into<Value>) -> SpaceOp {
        SpaceOp::from_record(self.record().clone().with(2, parent))
    }

    /// `set`; `None` clears the field.
    pub fn set(node: NodeId, key: u64, value: Option<Value>) -> SpaceOp {
        SpaceOp::from_record(
            Record::new()
                .with(0, 33u32)
                .with(1, node)
                .with(2, key)
                .with_opt(3, value),
        )
    }

    /// `set` written beside: its value is added to the field's values and
    /// supersedes none of them.
    pub fn set_beside(node: NodeId, key: u64, value: Option<Value>) -> SpaceOp {
        SpaceOp::from_record(
            Record::new()
                .with(0, 33u32)
                .with(1, node)
                .with(2, key)
                .with_opt(3, value)
                .with(4, true),
        )
    }

    /// `move`.
    pub fn mv(node: NodeId, parent: NodeId, name: &str) -> SpaceOp {
        SpaceOp::from_record(
            Record::new()
                .with(0, 34u32)
                .with(1, node)
                .with(2, parent)
                .with(3, name),
        )
    }

    /// `delete`.
    pub fn delete(node: NodeId) -> SpaceOp {
        SpaceOp::from_record(Record::new().with(0, 35u32).with(1, node))
    }

    /// `delete` written beside: it deletes nothing and flags a delete
    /// conflict.
    pub fn delete_beside(node: NodeId) -> SpaceOp {
        SpaceOp::from_record(Record::new().with(0, 35u32).with(1, node).with(2, true))
    }

    /// `restore`.
    pub fn restore(node: NodeId) -> SpaceOp {
        SpaceOp::from_record(Record::new().with(0, 36u32).with(1, node))
    }

    /// `checkpoint` (`state.md#checkpoints`) of the state at `frontier`,
    /// whose canonical state hashes to `root`, with a state blob reference
    /// that names no blob anyone keeps: for tests of what a checkpoint
    /// claims, where nobody fetches the blob. A checkpoint always has its
    /// field 3 (D203 #2); software writes
    /// [`checkpoint_with_state`](Self::checkpoint_with_state).
    pub fn checkpoint(frontier: &[EntryId], root: [u8; 32]) -> SpaceOp {
        let unkept = crate::files::BlobRef {
            id: root,
            key: [0; 32],
            size: 0,
            levels: 0,
        };
        SpaceOp::checkpoint_with_state(frontier, root, &unkept.to_record())
    }

    /// `checkpoint` (`state.md#checkpoints`) of the state at `frontier`,
    /// whose canonical state hashes to `root`, with field 3, `state`: a
    /// blob reference to that canonical state.
    pub fn checkpoint_with_state(frontier: &[EntryId], root: [u8; 32], state: &Record) -> SpaceOp {
        SpaceOp::from_record(
            Record::new()
                .with(0, 37u32)
                .with(1, id_list(frontier))
                .with(2, root)
                .with(3, state.clone()),
        )
    }

    /// The op's number, if it has one.
    pub fn number(&self) -> Option<u64> {
        self.record.get(0).and_then(|v| v.as_uint())
    }
}

/// A space entry: a signed object with exactly one signature.
#[derive(Clone, Debug, PartialEq)]
pub struct SpaceEntry {
    /// The signed object; `None` in a [skeleton](SpaceEntry::skeleton).
    signed: Option<SignedObject>,
    id: EntryId,
    signer: KeyId,
    space: Option<SpaceId>,
    parents: Vec<EntryId>,
    author: IdentityId,
    author_head: EntryId,
    ops: Vec<SpaceOp>,
    time: Option<u64>,
    epoch: EpochId,
    wraps_hash: Option<[u8; 32]>,
    member_keys: Option<Vec<KeyMark>>,
    /// Space suite 2: whether its signature verified under the key its
    /// record names, once checked (`suites/space-2.md#what-a-verifier-accepts`).
    /// `None` for a suite 1 entry, checked as it was read.
    two: Option<Checked2>,
}

/// What checking a space suite 2 signature found, kept once known. Not
/// part of what an entry is: two copies of an entry are equal whatever
/// either has checked.
#[derive(Clone, Debug, Default)]
struct Checked2(Arc<OnceLock<bool>>);

impl PartialEq for Checked2 {
    fn eq(&self, _: &Checked2) -> bool {
        true
    }
}

impl SpaceEntry {
    /// Checks a signed object as a space entry: kind 4, exactly one valid
    /// signature, and the field shapes of `spaces.md`.
    pub fn from_signed(signed: SignedObject) -> Result<SpaceEntry, Error> {
        Self::read(signed, false)
    }

    /// [`from_signed`](Self::from_signed), where `just_signed` says that
    /// its signature was made here and verified as it was (D195): it is
    /// not verified a second time.
    fn read(signed: SignedObject, just_signed: bool) -> Result<SpaceEntry, Error> {
        let r = signed.inner();
        if r.kind()? != Kind::Core(SPACE_ENTRY) {
            return Err(Error::Malformed("not a space entry"));
        }
        if signed.signatures().len() != 1 {
            return Err(Error::Malformed("an entry has exactly one signature"));
        }
        // Space suite 1 is checked here, by the key its record holds. A
        // space suite 2 signature is checked against the whole key its
        // record names by fingerprint, which only the author's log holds:
        // where the log is ([`SpaceEntry::verifies_under`]). Here only its
        // length, which is exact (`suites/space-2.md#what-a-verifier-accepts`,
        // point 1). Whether the suite is the space's is the space's to say.
        let id = signed.id();
        let two = match signed.signatures()[0].signature.len() {
            64 => {
                if !just_signed {
                    verify_signature_of(&id, &signed.signatures()[0])
                        .map_err(|_| Error::BadSignature)?;
                }
                None
            }
            cardinal_crypto::space2::SIGNATURE_LEN => {
                let checked = Checked2::default();
                if just_signed {
                    let _ = checked.0.set(true);
                }
                Some(checked)
            }
            _ => return Err(Error::Malformed("a signature of no space suite's length")),
        };
        let space: Option<SpaceId> = r.opt_bytes_n(1)?;
        let member_keys = key_marks(r)?;
        let mut parents = Vec::new();
        for v in r.opt_list(2)?.unwrap_or(&[]) {
            parents.push(
                v.as_bytes()
                    .and_then(|b| <[u8; 32]>::try_from(b).ok())
                    .ok_or(Error::Malformed("parent"))?,
            );
        }
        // No genesis is implicit: one whose `start` names no protocol
        // record, or that has no `start`, is malformed, in a draft and
        // after the freeze (`evolution.md#declaring-what-you-speak`).
        if space.is_none() && genesis_protocol(r).is_none() {
            return Err(Error::Malformed("a genesis names its protocol"));
        }
        // and every space's genesis names its suite (D136), read where the
        // base is this one
        let this_base = genesis_protocol(r).is_some_and(|p| p.is_known());
        if space.is_none() && this_base && genesis_suite(r).is_none() {
            return Err(Error::Malformed("a genesis names its suite"));
        }
        match space {
            None if r.contains(2) => return Err(Error::Malformed("genesis has no parents")),
            Some(_) if parents.is_empty() => {
                return Err(Error::Malformed("a non-genesis entry has parents"))
            }
            _ => {}
        }
        let mut sorted = parents.clone();
        sorted.sort_unstable();
        sorted.dedup();
        if sorted.len() != parents.len() {
            return Err(Error::Malformed("repeated parent"));
        }
        // An index becomes an id on the way in: the entry's id is known,
        // so each op is read in its place, and a parent given as the index
        // of an earlier `create` is held as the id of the node it makes.
        // Nothing after this knows an index exists. The entry keeps its
        // bytes.
        let author: IdentityId = r.bytes_n(3)?;
        let mut ops: Vec<SpaceOp> = Vec::new();
        // always there, empty where there is nothing to say: absent is not
        // empty (`spaces.md#entries-and-sealed-entries`)
        for v in r.list(5)? {
            let record = v.as_record().cloned();
            let record = record.ok_or(Error::Malformed("an op is a record"))?;
            let at = ops.len() as u64;
            let made = |index: u64| {
                // earlier, and a `create`
                let earlier = index < at;
                let creates = || matches!(ops[index as usize].body(), SpaceOpBody::Create { .. });
                (earlier && creates()).then(|| derived_id(&id, index as usize))
            };
            let mut op = SpaceOp::read(record, &made);
            // A checkpoint's frontier, when given, is its entry's own
            // parents, or the op is malformed (D176): not that op.
            if let SpaceOpBody::Checkpoint { frontier, .. } = op.body() {
                let mut f = frontier.clone();
                f.sort_unstable();
                let mut p = parents.clone();
                p.sort_unstable();
                if op.record().contains(1) && f != p {
                    op.body = SpaceOpBody::Unknown { number: Some(37) };
                }
            }
            // A `succeed` that names its own writer as the new owner hands
            // nothing on, and is malformed (D334).
            if let SpaceOpBody::Succeed {
                new_owner: Some(Some(o)),
                ..
            } = op.body()
            {
                if *o == author {
                    op.body = SpaceOpBody::Unknown { number: Some(8) };
                }
            }
            ops.push(op);
        }
        Ok(SpaceEntry {
            space,
            parents,
            author,
            author_head: r.bytes_n(4)?,
            ops,
            time: r.opt_uint(6)?,
            epoch: r.bytes_n(7)?,
            wraps_hash: r.opt_bytes_n(8)?,
            member_keys,
            id,
            signer: signed.signatures()[0].key,
            signed: Some(signed),
            two,
        })
    }

    /// Whether its signature is space suite 2's: 2,420 bytes, to be checked
    /// against a key its author's log lists. A skeleton says nothing.
    pub fn signed_in_suite_2(&self) -> bool {
        self.two.is_some()
    }

    /// Whether its signature is of the suite `suite`'s length: what every
    /// entry of a space of that suite is signed in
    /// (`suites/space-2.md#what-a-verifier-accepts`, point 1). A skeleton,
    /// which holds no signature, is taken as it was checked whole.
    pub fn signed_in(&self, suite: &[u8; 32]) -> bool {
        if self.signed.is_none() {
            return true;
        }
        let two = *suite == cardinal_identity::suites::space_suite_2();
        self.two.is_some() == two
    }

    /// Space suite 2: whether its signature verifies under `public`, the
    /// whole space key its record names (points 3 and 4 of
    /// `suites/space-2.md#what-a-verifier-accepts`): `public` has that
    /// fingerprint, is not weak, and `ML-DSA.Verify` of the id under
    /// `cardinal space 2 entry` holds. The answer is kept: it depends on
    /// nothing else. A suite 1 entry was checked when it was read, and a
    /// skeleton when it was held whole: both are taken.
    pub fn verifies_under(&self, public: &[u8]) -> bool {
        let Some(two) = &self.two else {
            return true;
        };
        if cardinal_crypto::space2::fingerprint(public) != self.signer {
            return false;
        }
        let Some(signed) = &self.signed else {
            return true;
        };
        *two.0.get_or_init(|| {
            let sig = &signed.signatures()[0].signature;
            cardinal_crypto::space2::verify(
                public,
                cardinal_crypto::space2::ENTRY_CONTEXT,
                &self.id,
                sig,
            )
            .is_ok()
        })
    }

    /// Decodes a signed object's bytes as a space entry.
    pub fn decode(bytes: &[u8]) -> Result<SpaceEntry, Error> {
        Self::from_signed(SignedObject::decode(bytes)?)
    }

    /// The entry id.
    pub fn id(&self) -> EntryId {
        self.id
    }

    /// The space id: field 1, or this entry's id for genesis.
    pub fn space(&self) -> SpaceId {
        self.space.unwrap_or_else(|| self.id())
    }

    /// Whether this is the genesis entry.
    pub fn is_genesis(&self) -> bool {
        self.space.is_none()
    }

    /// The parents.
    pub fn parents(&self) -> &[EntryId] {
        &self.parents
    }

    /// The author identity.
    pub fn author(&self) -> IdentityId {
        self.author
    }

    /// The cited head of the author's identity log.
    pub fn author_head(&self) -> EntryId {
        self.author_head
    }

    /// The ops.
    pub fn ops(&self) -> &[SpaceOp] {
        &self.ops
    }

    /// The author's clock, display only.
    pub fn time(&self) -> Option<u64> {
        self.time
    }

    /// The epoch this entry is encrypted under.
    pub fn epoch(&self) -> EpochId {
        self.epoch
    }

    /// The hash of the sealed entry's wraps, if it carries any.
    pub fn wraps_hash(&self) -> Option<[u8; 32]> {
        self.wraps_hash
    }

    /// The encryption keys its writer knew (field 10,
    /// `spaces.md#the-keys-a-writer-knew`, D354); `None` where it does not
    /// say: it carries no wraps, or was written before D354.
    pub fn member_keys(&self) -> Option<&[KeyMark]> {
        self.member_keys.as_deref()
    }

    /// The signing key.
    pub fn signer(&self) -> KeyId {
        self.signer
    }

    /// The signed object.
    ///
    /// # Panics
    ///
    /// For a [skeleton](SpaceEntry::skeleton), which has none:
    /// [`try_signed`](Self::try_signed) is for an entry that may be one.
    pub fn signed(&self) -> &SignedObject {
        self.signed
            .as_ref()
            .expect("a skeleton has no signed object")
    }

    /// The signed object; `None` in a [skeleton](SpaceEntry::skeleton).
    pub fn try_signed(&self) -> Option<&SignedObject> {
        self.signed.as_ref()
    }

    /// The inner record, with any unknown fields.
    ///
    /// # Panics
    ///
    /// For a [skeleton](SpaceEntry::skeleton).
    pub fn record(&self) -> &Record {
        self.signed().inner()
    }

    /// The encoding of the signed object.
    ///
    /// # Panics
    ///
    /// For a [skeleton](SpaceEntry::skeleton).
    pub fn encode(&self) -> Vec<u8> {
        self.signed().encode()
    }

    /// Whether this is a [skeleton](SpaceEntry::skeleton): what a light
    /// holder keeps of an entry before its checkpoint.
    pub fn is_skeleton(&self) -> bool {
        self.signed.is_none()
    }

    /// What a light holder keeps of an entry before its checkpoint
    /// (`state.md#light-holders`): everything that whether an entry is
    /// valid is told from, and nothing of what it does to the state. Its
    /// id, parents, author, signing key, cited head, epoch and time; its
    /// control ops and its `set`s of its author's own reach node as they
    /// are; and of every other op only its number, once for each number
    /// (`{0: n}`), so that the role its ops need is the same. No
    /// signature: the entry was checked when it was held whole.
    pub fn skeleton(&self) -> SpaceEntry {
        let own_reach = crate::state::reach_node_id(&self.author);
        let mut ops: Vec<SpaceOp> = Vec::new();
        let mut numbers: Vec<Option<u64>> = Vec::new();
        for op in &self.ops {
            let kept = op.body().is_control()
                || matches!(op.body(), SpaceOpBody::Set { node, .. } if *node == own_reach);
            if kept {
                ops.push(op.clone());
            } else if !numbers.contains(&op.number()) {
                numbers.push(op.number());
                let mut r = Record::new();
                if let Some(v) = op.record.get(0) {
                    r = r.with(0, v.clone());
                }
                ops.push(SpaceOp::from_record(r));
            }
        }
        SpaceEntry {
            signed: None,
            id: self.id,
            signer: self.signer,
            space: self.space,
            parents: self.parents.clone(),
            author: self.author,
            author_head: self.author_head,
            ops,
            time: self.time,
            epoch: self.epoch,
            wraps_hash: self.wraps_hash,
            member_keys: self.member_keys.clone(),
            two: None,
        }
    }

    /// A skeleton read back from what [`SpaceEntry::skeleton`] kept.
    #[allow(clippy::too_many_arguments)]
    pub fn from_skeleton(
        id: EntryId,
        signer: KeyId,
        space: SpaceId,
        parents: Vec<EntryId>,
        author: IdentityId,
        author_head: EntryId,
        ops: Vec<SpaceOp>,
        time: Option<u64>,
        epoch: EpochId,
    ) -> SpaceEntry {
        SpaceEntry {
            signed: None,
            id,
            signer,
            space: Some(space),
            parents,
            author,
            author_head,
            ops,
            time,
            epoch,
            wraps_hash: None,
            member_keys: None,
            two: None,
        }
    }

    /// Whether this entry starts an epoch (genesis or `rotate`).
    pub fn starts_epoch(&self) -> bool {
        self.is_genesis()
            || self
                .ops
                .iter()
                .any(|o| matches!(o.body(), SpaceOpBody::Rotate { .. }))
    }

    /// The profile named by the genesis `start` op.
    pub fn profile(&self) -> Option<Profile> {
        self.ops.iter().find_map(|o| match o.body() {
            SpaceOpBody::Start { profile, .. } => Some(*profile),
            _ => None,
        })
    }
}

/// The hash bound by field 8: `BLAKE3` of the encoded list of wraps.
pub fn wraps_hash(wraps: &[Sealed]) -> [u8; 32] {
    *blake3::hash(&Value::list(wraps.iter().map(Sealed::to_record)).encode()).as_bytes()
}

/// The first 8 bytes of the fingerprint of an identity's encryption key, as
/// an entry's field 10 names it (`spaces.md#the-keys-a-writer-knew`).
pub type KeyMark = [u8; 8];

/// The [`KeyMark`] of `key`.
pub fn key_mark(key: &HybridPublicKey) -> KeyMark {
    mark_of(&key.fingerprint())
}

/// The [`KeyMark`] of a key by its fingerprint.
pub fn mark_of(fingerprint: &[u8; 32]) -> KeyMark {
    let mut mark = [0; 8];
    mark.copy_from_slice(&fingerprint[..8]);
    mark
}

/// Field 10 of an entry: ascending, each once, and only beside a field 8.
fn key_marks(r: &Record) -> Result<Option<Vec<KeyMark>>, Error> {
    const BAD: Error = Error::Malformed("member keys");
    let Some(items) = r.opt_list(10)? else {
        return Ok(None);
    };
    if !r.contains(8) {
        return Err(BAD);
    }
    let mut out: Vec<KeyMark> = Vec::with_capacity(items.len());
    for v in items {
        let mark = v.as_bytes().and_then(|b| KeyMark::try_from(b).ok());
        let mark = mark.ok_or(BAD)?;
        if out.last().is_some_and(|before| *before >= mark) {
            return Err(BAD);
        }
        out.push(mark);
    }
    Ok(Some(out))
}

/// Builds and signs a space entry.
#[derive(Clone, Debug)]
pub struct SpaceEntryBuilder {
    space: Option<SpaceId>,
    parents: Vec<EntryId>,
    author: IdentityId,
    author_head: EntryId,
    ops: Vec<SpaceOp>,
    time: Option<u64>,
    epoch: EpochId,
    wraps_hash: Option<[u8; 32]>,
    member_keys: Option<Vec<KeyMark>>,
    extra: Record,
    suite: Option<[u8; 32]>,
}

impl SpaceEntryBuilder {
    /// A genesis entry.
    pub fn genesis(author: IdentityId, author_head: EntryId, epoch: EpochId) -> SpaceEntryBuilder {
        SpaceEntryBuilder {
            space: None,
            parents: Vec::new(),
            author,
            author_head,
            ops: Vec::new(),
            time: None,
            epoch,
            wraps_hash: None,
            member_keys: None,
            extra: Record::new(),
            suite: None,
        }
    }

    /// An entry of `space` after `parents`.
    pub fn new(
        space: SpaceId,
        parents: &[EntryId],
        author: IdentityId,
        author_head: EntryId,
        epoch: EpochId,
    ) -> SpaceEntryBuilder {
        let mut parents = parents.to_vec();
        parents.sort_unstable();
        parents.dedup();
        SpaceEntryBuilder {
            space: Some(space),
            parents,
            author,
            author_head,
            ops: Vec::new(),
            time: None,
            epoch,
            wraps_hash: None,
            member_keys: None,
            extra: Record::new(),
            suite: None,
        }
    }

    /// Appends an op.
    pub fn op(mut self, op: SpaceOp) -> SpaceEntryBuilder {
        self.ops.push(op);
        self
    }

    /// Appends ops.
    pub fn ops(mut self, ops: impl IntoIterator<Item = SpaceOp>) -> SpaceEntryBuilder {
        self.ops.extend(ops);
        self
    }

    /// Sets the display time.
    pub fn time(mut self, ms: u64) -> SpaceEntryBuilder {
        self.time = Some(ms);
        self
    }

    /// Binds the wraps the sealed entry will carry.
    pub fn wraps(mut self, wraps: &[Sealed]) -> SpaceEntryBuilder {
        self.wraps_hash = Some(wraps_hash(wraps));
        self
    }

    /// Says which encryption keys its writer knew, beside
    /// [`wraps`](Self::wraps) (D354): in any order, and more than once.
    pub fn member_keys(mut self, keys: impl IntoIterator<Item = KeyMark>) -> SpaceEntryBuilder {
        let mut keys: Vec<KeyMark> = keys.into_iter().collect();
        keys.sort_unstable();
        keys.dedup();
        self.member_keys = Some(keys);
        self
    }

    /// Adds a field this implementation does not define.
    pub fn extra_field(mut self, key: u64, value: impl Into<Value>) -> SpaceEntryBuilder {
        self.extra.insert(key, value);
        self
    }

    /// Signs in the space suite `suite`, the space's: suite 1 (as without
    /// this) or suite 2.
    pub fn in_suite(mut self, suite: [u8; 32]) -> SpaceEntryBuilder {
        self.suite = Some(suite);
        self
    }

    /// Signs with the author device's space key of the entry's suite:
    /// `key`, its space key of suite 1, or in suite 2 the key
    /// [`cardinal_identity::suites::space_2_key_of`] gives for it, named by
    /// fingerprint, hedged and verified before release.
    pub fn sign(self, key: &SigningKey) -> Result<SpaceEntry, Error> {
        let r = self
            .extra
            .with(0, SPACE_ENTRY as u32)
            .with_opt(1, self.space)
            .with_opt(
                2,
                (!self.parents.is_empty())
                    .then(|| Value::list(self.parents.iter().map(|p| Value::from(*p)))),
            )
            .with(3, self.author)
            .with(4, self.author_head)
            .with(5, Value::list(self.ops.iter().map(|o| o.record.clone())))
            .with_opt(
                6,
                self.time
                    .and_then(|t| cardinal_encoding::Int::from_u64(t).map(Value::Int)),
            )
            .with(7, self.epoch)
            .with_opt(8, self.wraps_hash)
            .with_opt(
                10,
                self.member_keys
                    .map(|k| Value::list(k.into_iter().map(Value::from))),
            );
        let mut obj = SignedObject::new(r);
        let two = cardinal_identity::suites::space_suite_2();
        if self.suite == Some(two) {
            let k = cardinal_identity::suites::space_2_key_of(key);
            let mut signed = Ok(Vec::new());
            obj.sign_with(&[k.fingerprint()], |_, id| {
                signed = k.sign(cardinal_crypto::space2::ENTRY_CONTEXT, id);
                signed.clone().unwrap_or_default()
            });
            signed.map_err(|_| Error::BadSignature)?;
            return SpaceEntry::read(obj, true);
        }
        key.sign_object(&mut obj);
        SpaceEntry::read(obj, true)
    }
}

/// A sealed entry: what is stored and transferred.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedEntry {
    record: Record,
    epoch: EpochId,
    nonce: [u8; 24],
    ciphertext: Vec<u8>,
    wraps: Option<Vec<Sealed>>,
}

fn aad(epoch: &EpochId, nonce: &[u8; 24]) -> Vec<u8> {
    Record::new()
        .with(0, SEALED_ENTRY as u32)
        .with(1, *epoch)
        .with(2, *nonce)
        .encode()
}

/// The nonce of a sealed entry: the first 24 bytes of
/// `BLAKE3.keyed_hash(entry key, plaintext)`, the plaintext being the
/// encoded signed object. So no two plaintexts are ever sealed under one
/// nonce, and a signed entry has exactly one sealed form.
fn nonce_for(entry_key: &[u8; 32], plaintext: &[u8]) -> [u8; 24] {
    keyed_hash(entry_key, plaintext)[..24]
        .try_into()
        .expect("24 bytes")
}

/// The hash a sealed entry's field 4 has to answer to: of the wraps list
/// exactly as the record carries it.
/// What the genesis `plaintext` names that this software does not read: a
/// base, or of a base it knows a space suite, read from the body of the
/// signed object and the protocol record of its `start`, whatever its
/// signature records hold (`evolution.md#a-base-a-device-does-not-know`,
/// D118, D136). `None` for anything else, which is read as any entry is.
pub fn held_of_genesis(plaintext: &[u8]) -> Option<Held> {
    held_of(&SignedObject::decode_any_suite(plaintext).ok()?)
}

/// [`held_of_genesis`] of an object already read.
fn held_of(signed: &SignedObject) -> Option<Held> {
    let r = signed.inner();
    let genesis = r.kind().ok()? == Kind::Core(SPACE_ENTRY) && !r.contains(1) && !r.contains(2);
    if !genesis {
        return None;
    }
    let base = genesis_protocol(r)?.base;
    if !cardinal_identity::known_base(&base) {
        return Some(Held::Base(base));
    }
    let suite = genesis_suite(r)?;
    (!cardinal_identity::suites::reads_space_suite(&suite)).then_some(Held::Suite(suite))
}

/// The base the genesis `plaintext` names, where it is one this software
/// does not know ([`held_of_genesis`]).
pub fn unknown_base_of_genesis(plaintext: &[u8]) -> Option<[u8; 32]> {
    match held_of_genesis(plaintext)? {
        Held::Base(b) => Some(b),
        Held::Suite(_) => None,
    }
}

/// The protocol record of a genesis's inner record: field 5 of its
/// `start`, the first op numbered 1, read as a protocol record. `None` if
/// there is no such op or it holds none.
fn genesis_protocol(r: &Record) -> Option<cardinal_identity::Protocol> {
    let start = r
        .opt_list(5)
        .ok()??
        .iter()
        .filter_map(Value::as_record)
        .find(|o| o.get(0).and_then(Value::as_uint) == Some(1))?;
    cardinal_identity::Protocol::from_record(start.opt_record(5).ok()??).ok()
}

/// The space suite a genesis's inner record names: field 3 of the protocol
/// record of its `start`, 32 bytes. `None` if there is none, or it is not
/// 32 bytes.
fn genesis_suite(r: &Record) -> Option<[u8; 32]> {
    let start = r
        .opt_list(5)
        .ok()??
        .iter()
        .filter_map(Value::as_record)
        .find(|o| o.get(0).and_then(Value::as_uint) == Some(1))?;
    start.opt_record(5).ok()??.opt_bytes_n::<32>(3).ok()?
}

fn carried_wraps_hash(r: &Record) -> Option<[u8; 32]> {
    r.get(4).map(|v| *blake3::hash(&v.encode()).as_bytes())
}

impl SealedEntry {
    /// Seals a signed entry under `epoch`, carrying `wraps` (which the
    /// entry must bind in field 8).
    pub fn seal(
        entry: &SpaceEntry,
        epoch: &EpochKey,
        wraps: Option<Vec<Sealed>>,
    ) -> Result<SealedEntry, Error> {
        if entry.epoch() != epoch.id() {
            return Err(Error::Mismatch("epoch"));
        }
        if entry.wraps_hash() != wraps.as_deref().map(wraps_hash) {
            return Err(Error::Mismatch("wraps hash"));
        }
        let plaintext = entry
            .try_signed()
            .ok_or(Error::NotAllowed("a skeleton cannot be sealed"))?
            .encode();
        Self::seal_bytes(plaintext, epoch, wraps)
    }

    /// Seals `plaintext`, the encoding of a signed space entry, as
    /// [`seal`](Self::seal) does, without reading it: for tests and tools
    /// that make what other software might write.
    pub fn seal_bytes(
        plaintext: Vec<u8>,
        epoch: &EpochKey,
        wraps: Option<Vec<Sealed>>,
    ) -> Result<SealedEntry, Error> {
        let k = epoch.entry_key();
        let nonce = nonce_for(&k, &plaintext);
        let epoch = epoch.id();
        let ciphertext = xchacha20poly1305_encrypt(&k, &nonce, &aad(&epoch, &nonce), &plaintext);
        let record = Record::new()
            .with(0, SEALED_ENTRY as u32)
            .with(1, epoch)
            .with(2, nonce)
            .with(3, ciphertext.clone())
            .with_opt(
                4,
                wraps
                    .as_ref()
                    .map(|w| Value::list(w.iter().map(Sealed::to_record))),
            );
        let s = SealedEntry {
            record,
            epoch,
            nonce,
            ciphertext,
            wraps,
        };
        if s.record.encoded_len() > MAX_SEALED_SIZE {
            return Err(Error::TooLarge);
        }
        Ok(s)
    }

    /// Decodes a sealed entry, as any holder does, whether or not it can
    /// open it. A sealed entry holds only fields 0 to 4 of its table:
    /// nothing would bind another, so one that has any is rejected. Field
    /// 5, the epoch key in the clear of a public space, is retired (D102),
    /// and a sealed entry that has one is rejected as one with any other.
    pub fn decode(bytes: &[u8]) -> Result<SealedEntry, Error> {
        if bytes.len() > MAX_SEALED_SIZE {
            return Err(Error::TooLarge);
        }
        let r = Record::decode(bytes)?;
        if r.kind()? != Kind::Core(SEALED_ENTRY) {
            return Err(Error::Malformed("not a sealed entry"));
        }
        if r.keys().any(|k| k > 4) {
            return Err(Error::Malformed(
                "a sealed entry holds only its five fields",
            ));
        }
        let epoch: EpochId = r.bytes_n(1)?;
        let wraps = match r.opt_list(4)? {
            Some(ws) => Some(
                ws.iter()
                    .map(|v| {
                        v.as_record()
                            .ok_or(Error::Malformed("wrap"))
                            .and_then(|w| Ok(Sealed::from_record(w)?))
                    })
                    .collect::<Result<Vec<_>, _>>()?,
            ),
            None => None,
        };
        Ok(SealedEntry {
            epoch,
            nonce: r.bytes_n(2)?,
            ciphertext: r.bytes(3)?.to_vec(),
            wraps,
            record: r,
        })
    }

    /// The encoding.
    pub fn encode(&self) -> Vec<u8> {
        self.record.encode()
    }

    /// The sealed id: `BLAKE3` of the encoding.
    pub fn sealed_id(&self) -> [u8; 32] {
        *blake3::hash(&self.encode()).as_bytes()
    }

    /// The epoch.
    pub fn epoch(&self) -> EpochId {
        self.epoch
    }

    /// The wraps, if this entry distributes an epoch key.
    pub fn wraps(&self) -> Option<&[Sealed]> {
        self.wraps.as_deref()
    }

    /// Opens with `key`, as a member does, and rejects what a member must:
    /// a nonce that is not the one derived from what the entry opens to, a
    /// signature that does not verify, an inner epoch that differs from the
    /// sealed one, wraps without their hash in the entry or the reverse,
    /// and wraps that are not the ones the entry binds.
    pub fn open_with(&self, key: &EpochKey) -> Result<SpaceEntry, Error> {
        if key.id() != self.epoch {
            return Err(Error::NoEpochKey);
        }
        let k = key.entry_key();
        let pt = xchacha20poly1305_decrypt(
            &k,
            &self.nonce,
            &aad(&self.epoch, &self.nonce),
            &self.ciphertext,
        )
        .map_err(|_| Error::Decrypt)?;
        if nonce_for(&k, &pt) != self.nonce {
            return Err(Error::Mismatch("nonce"));
        }
        // A genesis names its base, and its suite, before anything they
        // decide, its signatures among them (D118, D136).
        let signed = SignedObject::decode_any_suite(&pt);
        if let Ok(signed) = &signed {
            if let Some(held) = self.held(signed)? {
                return Err(held.error());
            }
        }
        let entry = match signed {
            Ok(signed) if !signed.is_other_suite() => SpaceEntry::from_signed(signed)?,
            // refused, and this says why
            _ => SpaceEntry::decode(&pt)?,
        };
        if entry.epoch() != self.epoch {
            return Err(Error::Mismatch("epoch"));
        }
        // the list as it is carried, so that nothing can be added to a wrap
        if entry.wraps_hash() != carried_wraps_hash(&self.record) {
            return Err(Error::Mismatch("wraps hash"));
        }
        Ok(entry)
    }

    /// A genesis held unjudged (D118, D136): where this opens, with a key
    /// from `keyring` or a wrap one of `identity_keys` opens, to a genesis
    /// that names a base, or a space suite, this software does not read,
    /// its id, by this base's rule over whatever its signature records
    /// hold, and what it names.
    pub fn held_genesis(
        &self,
        keyring: &Keyring,
        identity_keys: &[&cardinal_crypto::HybridKeyPair],
    ) -> Option<(SpaceId, Held)> {
        let key = keyring.get(&self.epoch).cloned().or_else(|| {
            self.wraps
                .as_deref()
                .and_then(|w| EpochKey::open_wraps(w, &self.epoch, identity_keys))
        })?;
        let k = key.entry_key();
        let pt = xchacha20poly1305_decrypt(
            &k,
            &self.nonce,
            &aad(&self.epoch, &self.nonce),
            &self.ciphertext,
        )
        .ok()?;
        if nonce_for(&k, &pt) != self.nonce {
            return None;
        }
        let signed = SignedObject::decode_any_suite(&pt).ok()?;
        let held = self.held(&signed).ok()??;
        Some((signed.id(), held))
    }

    /// Where `signed`, this sealed entry opened, is a genesis naming a base or
    /// a space suite this software does not read, what it names, once the
    /// inner entry's fields 7 and 8 answer to the sealed entry's fields 1
    /// and 4: all a device reads of what it holds unjudged, with the
    /// envelope, which every base keeps (D131). A held genesis whose epoch
    /// or wraps hash does not answer is malformed.
    fn held(&self, signed: &SignedObject) -> Result<Option<Held>, Error> {
        let Some(held) = held_of(signed) else {
            return Ok(None);
        };
        self.envelope(signed)?;
        Ok(Some(held))
    }

    /// What every base keeps of `signed`, this sealed entry opened (D131): a
    /// signed object whose inner entry is of kind 4, with field 7 the
    /// sealed field 1 and field 8 the hash of the sealed field 4. Nothing
    /// else of it is read.
    fn envelope(&self, signed: &SignedObject) -> Result<(), Error> {
        let r = signed.inner();
        if r.kind()? != Kind::Core(SPACE_ENTRY) {
            return Err(Error::Malformed("not a space entry"));
        }
        if r.bytes_n::<16>(7)? != self.epoch {
            return Err(Error::Mismatch("epoch"));
        }
        if r.opt_bytes_n::<32>(8)? != carried_wraps_hash(&self.record) {
            return Err(Error::Mismatch("wraps hash"));
        }
        Ok(())
    }

    /// Reads a sealed entry of a space held unjudged, as far as every
    /// base keeps (`evolution.md#a-base-a-device-does-not-know`, D131):
    /// opens it with its epoch's key from `keyring`, checks its nonce, and
    /// reads the inner entry's kind and fields 7 and 8 against the sealed
    /// fields 1 and 4. [`Error::NoEpochKey`] where `keyring` has no key
    /// for it: it waits until one comes (D216). Any other error: it is
    /// malformed to this device.
    pub fn read_held(&self, keyring: &Keyring) -> Result<(), Error> {
        let key = keyring.get(&self.epoch).ok_or(Error::NoEpochKey)?;
        let k = key.entry_key();
        let pt = xchacha20poly1305_decrypt(
            &k,
            &self.nonce,
            &aad(&self.epoch, &self.nonce),
            &self.ciphertext,
        )
        .map_err(|_| Error::Decrypt)?;
        if nonce_for(&k, &pt) != self.nonce {
            return Err(Error::Mismatch("nonce"));
        }
        self.envelope(&SignedObject::decode_any_suite(&pt)?)
    }

    /// The epoch keys that wraps among `sealed` carry to one of
    /// `identity_keys`: what a device holds of a space it holds unjudged,
    /// which carries keys no other way it reads
    /// (`evolution.md#a-base-a-device-does-not-know`).
    pub fn wrapped_keys(
        sealed: &[SealedEntry],
        identity_keys: &[&cardinal_crypto::HybridKeyPair],
    ) -> Keyring {
        let mut ring = Keyring::new();
        for s in sealed {
            if let Some(k) = s
                .wraps()
                .and_then(|w| EpochKey::open_wraps(w, &s.epoch, identity_keys))
            {
                ring.add(k);
            }
        }
        ring
    }

    /// Opens with a key from `keyring`, or a wrap that one of
    /// `identity_keys` opens. Returns the entry and the epoch key used.
    pub fn open(
        &self,
        keyring: &Keyring,
        identity_keys: &[&cardinal_crypto::HybridKeyPair],
    ) -> Result<(SpaceEntry, EpochKey), Error> {
        let key = keyring
            .get(&self.epoch)
            .cloned()
            .or_else(|| {
                self.wraps
                    .as_deref()
                    .and_then(|w| EpochKey::open_wraps(w, &self.epoch, identity_keys))
            })
            .ok_or(Error::NoEpochKey)?;
        Ok((self.open_with(&key)?, key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cardinal_crypto::HybridKeyPair;

    /// D168 #11 (`spaces.md#control-operations`): a `start`'s fields 3,
    /// 4, 6 and 8 are all there or none is; one with some of them is
    /// malformed, and so no `start`.
    #[test]
    fn a_starts_succession_fields_are_all_there_or_none_is() {
        let base = || {
            Record::new()
                .with(0, 1u32)
                .with(1, Profile::RELATIONSHIP.to_value())
                .with(5, draft_protocol())
        };
        let state = Record::new().with(1, vec![9u8; 32]);
        let fields: [(u64, Value); 4] = [
            (3, Value::from(vec![1u8; 32])),
            (4, Value::from(state)),
            (6, Value::list([Value::from(vec![2u8; 32])])),
            (
                8,
                Value::list([Value::from(
                    Record::new()
                        .with(1, vec![3u8; 32])
                        .with(2, Value::list([Value::from(vec![4u8; 32])])),
                )]),
            ),
        ];
        let is_start =
            |r: Record| matches!(SpaceOp::from_record(r).body(), SpaceOpBody::Start { .. });
        assert!(is_start(base()), "none of them");
        let mut all = base();
        for (k, v) in fields.iter().cloned() {
            all = all.with(k, v);
        }
        assert!(is_start(all), "all of them");
        // every proper, non-empty subset is malformed
        for mask in 1u8..15 {
            let mut r = base();
            for (i, (k, v)) in fields.iter().cloned().enumerate() {
                if mask & (1 << i) != 0 {
                    r = r.with(k, v);
                }
            }
            assert!(!is_start(r), "fields of mask {mask:04b}");
        }
    }

    /// D118 (`evolution.md#a-base-a-device-does-not-know`): a space's
    /// genesis that names a base this software does not know is held
    /// unjudged, whatever its signature records hold: opening it says
    /// which base, and does not call it malformed for their lengths. One
    /// that names the zero base with them is malformed.
    #[test]
    fn a_genesis_of_an_unknown_base_is_held_whatever_its_signatures_hold() {
        let device = SigningKey::from_seed(&[1; 32]);
        let member = cardinal_crypto::HybridKeyPair::from_seed(b"member");
        let sealed_with = |base: [u8; 32], other_suite: bool| {
            let epoch = EpochKey::from_bytes([base[0]; 32]);
            let wraps = vec![epoch.wrap(member.public_key())];
            let one = cardinal_identity::suites::space_suite_1();
            let start = Record::new()
                .with(0, 1u32)
                .with(1, 4u32)
                .with(5, Record::new().with(1, base).with(3, one));
            let e = SpaceEntryBuilder::genesis([2; 32], [3; 32], epoch.id())
                .op(SpaceOp::from_record(start))
                .wraps(&wraps)
                .sign(&device)
                .unwrap();
            let signed = e.try_signed().unwrap();
            let plaintext = if other_suite {
                // a key and a signature of another suite's lengths
                let sig = Record::new()
                    .with(1, vec![5u8; 1312])
                    .with(2, vec![6u8; 2420]);
                Record::new()
                    .with(0, 1u32)
                    .with(1, signed.body().to_vec())
                    .with(2, vec![Value::from(sig)])
                    .encode()
            } else {
                // suite 1's lengths, and a signature that does not verify
                let sig = Record::new().with(1, [5u8; 32]).with(2, [6u8; 64]);
                Record::new()
                    .with(0, 1u32)
                    .with(1, signed.body().to_vec())
                    .with(2, vec![Value::from(sig)])
                    .encode()
            };
            SealedEntry::seal_bytes(plaintext, &epoch, Some(wraps)).unwrap()
        };
        for other_suite in [true, false] {
            let s = sealed_with([9; 32], other_suite);
            let opened = s.open(&Keyring::new(), &[&member]);
            assert_eq!(
                opened.err(),
                Some(Error::UnknownBase([9; 32])),
                "{other_suite}"
            );
            let (id, base) = s.held_genesis(&Keyring::new(), &[&member]).unwrap();
            assert_eq!(base, Held::Base([9; 32]));
            let pt = {
                let k = EpochKey::from_bytes([9; 32]).entry_key();
                xchacha20poly1305_decrypt(&k, &s.nonce, &aad(&s.epoch, &s.nonce), &s.ciphertext)
                    .unwrap()
            };
            assert_eq!(id, SignedObject::decode_any_suite(&pt).unwrap().id());
            assert_eq!(
                unknown_base_of_genesis(&{
                    let k = EpochKey::from_bytes([9; 32]).entry_key();
                    xchacha20poly1305_decrypt(&k, &s.nonce, &aad(&s.epoch, &s.nonce), &s.ciphertext)
                        .unwrap()
                }),
                Some([9; 32])
            );
            let s = sealed_with([0; 32], other_suite);
            let opened = s.open(&Keyring::new(), &[&member]);
            assert!(
                !matches!(opened, Ok(_) | Err(Error::UnknownBase(_))),
                "{other_suite}: {opened:?}"
            );
        }
    }

    /// `spaces.md#the-keys-a-writer-knew` (D354): field 10 is written in
    /// ascending order and once each, read back as written, and an entry
    /// whose field 10 is anything else is malformed. One without it is not.
    #[test]
    fn the_keys_a_writer_knew_are_strict() {
        let device = SigningKey::from_seed(&[3; 32]);
        let wraps =
            vec![EpochKey::from_bytes([8; 32]).wrap(HybridKeyPair::from_seed(b"m").public_key())];
        let entry =
            || SpaceEntryBuilder::new([1; 32], &[[2; 32]], [4; 32], [5; 32], [6; 16]).wraps(&wraps);
        let marks = |list: &[&[u8]]| Value::list(list.iter().map(|b| Value::from(b.to_vec())));
        let read = |b: SpaceEntryBuilder| {
            let e = b.sign(&device);
            e.map(|e| e.member_keys().map(<[KeyMark]>::to_vec))
        };
        let out_of_order = entry().member_keys([[9; 8], [7; 8], [9; 8]]);
        assert_eq!(read(out_of_order), Ok(Some(vec![[7; 8], [9; 8]])));
        assert_eq!(read(entry().member_keys([])), Ok(Some(vec![])));
        assert_eq!(read(entry()), Ok(None));
        for (what, value) in [
            ("descending", marks(&[&[9; 8], &[7; 8]])),
            ("twice", marks(&[&[7; 8], &[7; 8]])),
            ("a whole fingerprint", marks(&[&[7; 32]])),
            ("not bytes", Value::list([Value::from(7u32)])),
            ("not a list", Value::from([7u8; 8])),
        ] {
            assert!(read(entry().extra_field(10, value)).is_err(), "{what}");
        }
        let alone = SpaceEntryBuilder::new([1; 32], &[[2; 32]], [4; 32], [5; 32], [6; 16]);
        let alone = alone.extra_field(10, marks(&[&[7; 8]]));
        assert!(read(alone).is_err(), "without wraps");
    }

    /// D131 (`evolution.md#what-every-base-keeps`): of a space genesis
    /// held unjudged a device reads the envelope and, of the inner entry,
    /// its kind, fields 7 and 8 against the sealed entry's fields 1 and 4,
    /// and the protocol record: whatever else it holds is not read. One
    /// whose field 7 or 8 does not answer is malformed.
    #[test]
    fn a_held_genesis_is_read_by_the_envelope_alone() {
        let member = HybridKeyPair::from_seed(b"member");
        let epoch = EpochKey::from_bytes([8; 32]);
        let wraps = vec![epoch.wrap(member.public_key())];
        let sig = Record::new()
            .with(1, vec![5u8; 1312])
            .with(2, vec![6u8; 2420]);
        let start = Record::new()
            .with(0, 1u32)
            .with(5, Record::new().with(1, [9u8; 32]));
        let inner = |epoch_id: Value, wraps_hash: Option<[u8; 32]>| {
            Record::new()
                .with(0, 4u32)
                // fields this base would refuse: an author of the wrong
                // length, no author head, a time that is text
                .with(3, [1u8; 7])
                .with(5, Value::list([start.clone()]))
                .with(6, "noon")
                .with(7, epoch_id)
                .with_opt(8, wraps_hash)
                .with(12, "a field nobody here defined")
        };
        let sealed = |body: Record| {
            let pt = Record::new()
                .with(0, 1u32)
                .with(1, body.encode())
                .with(2, vec![Value::from(sig.clone())])
                .encode();
            SealedEntry::seal_bytes(pt, &epoch, Some(wraps.clone())).unwrap()
        };
        let good = sealed(inner(Value::from(epoch.id()), Some(wraps_hash(&wraps))));
        let (_, base) = good.held_genesis(&Keyring::new(), &[&member]).unwrap();
        assert_eq!(base, Held::Base([9; 32]));
        assert_eq!(
            good.open(&Keyring::new(), &[&member]).err(),
            Some(Error::UnknownBase([9; 32]))
        );
        for (what, body) in [
            (
                "another epoch",
                inner(Value::from([1u8; 16]), Some(wraps_hash(&wraps))),
            ),
            ("no wraps hash", inner(Value::from(epoch.id()), None)),
            (
                "another wraps hash",
                inner(Value::from(epoch.id()), Some([2; 32])),
            ),
            (
                "an epoch of another length",
                inner(Value::from([1u8; 8]), Some(wraps_hash(&wraps))),
            ),
        ] {
            let s = sealed(body);
            assert_eq!(s.held_genesis(&Keyring::new(), &[&member]), None, "{what}");
            let opened = s.open(&Keyring::new(), &[&member]);
            assert!(
                !matches!(opened, Ok(_) | Err(Error::UnknownBase(_))),
                "{what}: {opened:?}"
            );
        }
    }

    /// D131 (`evolution.md#a-base-a-device-does-not-know`): of each later
    /// sealed entry of a space held unjudged a device reads the envelope
    /// alone. It opens it with the epoch key a wrap carries to it, checks
    /// the nonce, and reads the inner entry's kind and fields 7 and 8
    /// against the sealed fields 1 and 4; whatever else the entry holds is
    /// not read. What does not answer is malformed; an entry whose key no
    /// wrap gives it yet waits (D216).
    #[test]
    fn a_later_entry_of_a_held_space_is_read_by_the_envelope_alone() {
        let member = HybridKeyPair::from_seed(b"member");
        let other = HybridKeyPair::from_seed(b"other");
        let one = EpochKey::from_bytes([8; 32]);
        let two = EpochKey::from_bytes([7; 32]);
        let to_member = vec![one.wrap(member.public_key())];
        let sig = Record::new()
            .with(1, vec![5u8; 1312])
            .with(2, vec![6u8; 2420]);
        let inner = |kind: u32, epoch_id: Value, wraps_hash: Option<[u8; 32]>| {
            Record::new()
                .with(0, kind)
                .with(1, [4u8; 7])
                .with(5, "ops of another base")
                .with(7, epoch_id)
                .with_opt(8, wraps_hash)
        };
        let plain = |body: Record| {
            Record::new()
                .with(0, 1u32)
                .with(1, body.encode())
                .with(2, vec![Value::from(sig.clone())])
                .encode()
        };
        let sealed = |body: Record, key: &EpochKey, wraps: Option<Vec<Sealed>>| {
            SealedEntry::seal_bytes(plain(body), key, wraps).unwrap()
        };
        // the start of epoch one, carrying its key to the member
        let first = sealed(
            inner(4, Value::from(one.id()), Some(wraps_hash(&to_member))),
            &one,
            Some(to_member.clone()),
        );
        let ring = SealedEntry::wrapped_keys(std::slice::from_ref(&first), &[&member]);
        assert!(ring.get(&one.id()).is_some());
        assert!(SealedEntry::wrapped_keys(std::slice::from_ref(&first), &[&other]).is_empty());
        let good = sealed(inner(4, Value::from(one.id()), None), &one, None);
        assert_eq!(first.read_held(&ring), Ok(()));
        assert_eq!(good.read_held(&ring), Ok(()));
        // a nonce that is not the one derived from what it opens to
        let wrong_nonce = {
            let pt = plain(inner(4, Value::from(one.id()), None));
            let k = one.entry_key();
            let nonce = [3u8; 24];
            let ct = xchacha20poly1305_encrypt(&k, &nonce, &aad(&one.id(), &nonce), &pt);
            let r = Record::new()
                .with(0, SEALED_ENTRY as u32)
                .with(1, one.id())
                .with(2, nonce)
                .with(3, ct);
            SealedEntry::decode(&r.encode()).unwrap()
        };
        let garbage = SealedEntry::seal_bytes(vec![1, 2, 3], &one, None).unwrap();
        for (what, s) in [
            ("a nonce not derived", wrong_nonce),
            (
                "another epoch",
                sealed(inner(4, Value::from(two.id()), None), &one, None),
            ),
            (
                "an epoch of another length",
                sealed(inner(4, Value::from([1u8; 8]), None), &one, None),
            ),
            (
                "an epoch that is text",
                sealed(inner(4, Value::from("one"), None), &one, None),
            ),
            (
                "a wraps hash with no wraps",
                sealed(inner(4, Value::from(one.id()), Some([2; 32])), &one, None),
            ),
            (
                "wraps with no hash",
                sealed(
                    inner(4, Value::from(one.id()), None),
                    &one,
                    Some(to_member.clone()),
                ),
            ),
            (
                "another kind",
                sealed(inner(2, Value::from(one.id()), None), &one, None),
            ),
            ("not a signed object", garbage),
        ] {
            let read = s.read_held(&ring);
            assert!(
                !matches!(read, Ok(()) | Err(Error::NoEpochKey)),
                "{what}: {read:?}"
            );
        }
        // An entry of epoch two waits while no wrap gives the member its
        // key, and is read once one does.
        let later = sealed(inner(4, Value::from(two.id()), None), &two, None);
        assert_eq!(later.read_held(&ring), Err(Error::NoEpochKey));
        let to_member_two = vec![two.wrap(other.public_key()), two.wrap(member.public_key())];
        let rotation = sealed(
            inner(4, Value::from(two.id()), Some(wraps_hash(&to_member_two))),
            &two,
            Some(to_member_two),
        );
        let ring = SealedEntry::wrapped_keys(&[first, rotation.clone()], &[&member]);
        assert_eq!(rotation.read_held(&ring), Ok(()));
        assert_eq!(later.read_held(&ring), Ok(()));
    }

    /// The id rule is the base's and outlives every suite (`spaces.md`): a
    /// space id is the id of its genesis, `BLAKE3({1: body, 2: keys})`,
    /// over the keys' bytes whatever their length. A genesis held unjudged
    /// with keys of another length (D118) is known by that id.
    #[test]
    fn the_id_rule_holds_over_keys_of_any_length() {
        let member = HybridKeyPair::from_seed(b"member");
        let epoch = EpochKey::from_bytes([6; 32]);
        let wraps = vec![epoch.wrap(member.public_key())];
        let start = Record::new()
            .with(0, 1u32)
            .with(1, 4u32)
            .with(5, Record::new().with(1, [9u8; 32]));
        let shape = SpaceEntryBuilder::genesis([2; 32], [3; 32], epoch.id())
            .op(SpaceOp::from_record(start))
            .wraps(&wraps)
            .sign(&SigningKey::from_seed(&[1; 32]))
            .unwrap();
        let body = shape.try_signed().unwrap().body().to_vec();
        for (key_len, sig_len) in [(1312, 2420), (33, 64), (2592, 4627)] {
            let key = vec![5u8; key_len];
            let sig = Record::new()
                .with(1, key.clone())
                .with(2, vec![6u8; sig_len]);
            let plaintext = Record::new()
                .with(0, 1u32)
                .with(1, body.clone())
                .with(2, vec![Value::from(sig)])
                .encode();
            let sealed = SealedEntry::seal_bytes(plaintext, &epoch, Some(wraps.clone())).unwrap();
            let (id, base) = sealed.held_genesis(&Keyring::new(), &[&member]).unwrap();
            assert_eq!(base, Held::Base([9; 32]));
            let keys = Value::list([Value::from(key)]);
            let want = *blake3::hash(&Record::new().with(1, body.clone()).with(2, keys).encode())
                .as_bytes();
            assert_eq!(id, want, "{key_len}");
        }
        // and suite 1's keys, by the same rule
        let good = SpaceEntryBuilder::genesis([2; 32], [3; 32], epoch.id())
            .op(SpaceOp::start(Profile::FILES))
            .wraps(&wraps)
            .sign(&SigningKey::from_seed(&[1; 32]))
            .unwrap();
        let keys = Value::list([Value::from(SigningKey::from_seed(&[1; 32]).public_key())]);
        let body = good.try_signed().unwrap().body().to_vec();
        let want = *blake3::hash(&Record::new().with(1, body).with(2, keys).encode()).as_bytes();
        assert_eq!(good.id(), want);
        assert_eq!(good.space(), want);
    }

    /// D136 (`evolution.md#a-space-suite-a-device-does-not-know`): a space
    /// genesis of a base this software knows, naming a space suite it does
    /// not read, is held unjudged as one of an unknown base is, whatever its
    /// signature records hold: opening it says which suite, and does not
    /// call it malformed for their lengths. Its id is the base's rule's.
    #[test]
    fn a_genesis_of_an_unknown_suite_is_held_whatever_its_signatures_hold() {
        let device = SigningKey::from_seed(&[1; 32]);
        let member = HybridKeyPair::from_seed(b"member");
        // suite 2 is read here now: a suite 3 stands for one that is not
        let three = *blake3::hash(b"cardinal draft space suite: 3").as_bytes();
        for suite in [three, [7; 32]] {
            for other_lengths in [true, false] {
                let epoch = EpochKey::from_bytes([suite[0]; 32]);
                let wraps = vec![epoch.wrap(member.public_key())];
                let start = Record::new()
                    .with(0, 1u32)
                    .with(1, 4u32)
                    .with(5, Record::new().with(1, [0u8; 32]).with(3, suite));
                let e = SpaceEntryBuilder::genesis([2; 32], [3; 32], epoch.id())
                    .op(SpaceOp::from_record(start))
                    .wraps(&wraps)
                    .sign(&device)
                    .unwrap();
                let signed = e.try_signed().unwrap();
                let sig = if other_lengths {
                    Record::new()
                        .with(1, vec![5u8; 32])
                        .with(2, vec![6u8; 2420])
                } else {
                    Record::new().with(1, [5u8; 32]).with(2, [6u8; 64])
                };
                let pt = Record::new()
                    .with(0, 1u32)
                    .with(1, signed.body().to_vec())
                    .with(2, vec![Value::from(sig)])
                    .encode();
                let id = SignedObject::decode_any_suite(&pt).unwrap().id();
                let s = SealedEntry::seal_bytes(pt, &epoch, Some(wraps)).unwrap();
                assert_eq!(
                    s.open(&Keyring::new(), &[&member]).err(),
                    Some(Error::UnknownSuite(suite)),
                    "{other_lengths}"
                );
                assert_eq!(
                    s.held_genesis(&Keyring::new(), &[&member]),
                    Some((id, Held::Suite(suite)))
                );
            }
        }
        // one this software writes is of a suite it reads
        let epoch = EpochKey::from_bytes([4; 32]);
        let wraps = vec![epoch.wrap(member.public_key())];
        let good = SpaceEntryBuilder::genesis([2; 32], [3; 32], epoch.id())
            .op(SpaceOp::start(Profile::FILES))
            .wraps(&wraps)
            .sign(&device)
            .unwrap();
        let s = SealedEntry::seal(&good, &epoch, Some(wraps)).unwrap();
        assert!(s.open(&Keyring::new(), &[&member]).is_ok());
        assert_eq!(s.held_genesis(&Keyring::new(), &[&member]), None);
    }

    /// D136 (`evolution.md#declaring-what-you-speak`): every space's
    /// genesis names its suite. One of a base this software knows whose
    /// protocol record has no field 3, or one that is not 32 bytes, is
    /// malformed, opened or read on its own, and is not held unjudged.
    #[test]
    fn a_genesis_with_no_space_suite_is_malformed() {
        let device = SigningKey::from_seed(&[1; 32]);
        let member = HybridKeyPair::from_seed(b"member");
        let epoch = EpochKey::from_bytes([5; 32]);
        let wraps = vec![epoch.wrap(member.public_key())];
        let good = SpaceEntryBuilder::genesis([2; 32], [3; 32], epoch.id())
            .op(SpaceOp::start(Profile::FILES))
            .wraps(&wraps)
            .sign(&device)
            .unwrap();
        let inner = good.try_signed().unwrap().inner().clone();
        for (what, record) in [
            ("no field 3", Record::new().with(1, [0u8; 32])),
            (
                "16 bytes",
                Record::new().with(1, [0u8; 32]).with(3, [7u8; 16]),
            ),
            ("a number", Record::new().with(1, [0u8; 32]).with(3, 1u32)),
        ] {
            let start = Record::new()
                .with(0, 1u32)
                .with(1, Profile::FILES.to_value())
                .with(5, record);
            let mut obj = SignedObject::new(inner.clone().with(5, Value::list([start])));
            device.sign_object(&mut obj);
            let bytes = obj.encode();
            assert!(SpaceEntry::decode(&bytes).is_err(), "{what}");
            let s = SealedEntry::seal_bytes(bytes, &epoch, Some(wraps.clone())).unwrap();
            let opened = s.open(&Keyring::new(), &[&member]);
            assert!(
                matches!(opened, Err(Error::Malformed(_))),
                "{what}: {opened:?}"
            );
            assert_eq!(s.held_genesis(&Keyring::new(), &[&member]), None, "{what}");
        }
    }

    /// No genesis is implicit (`evolution.md#declaring-what-you-speak`): a
    /// space genesis whose `start` names no protocol record, or that has
    /// no `start`, is malformed, opened from its sealed entry or read on
    /// its own; it is not held unjudged either. A later entry carries none.
    #[test]
    fn a_genesis_with_no_protocol_record_is_malformed() {
        let device = SigningKey::from_seed(&[1; 32]);
        let member = HybridKeyPair::from_seed(b"member");
        let epoch = EpochKey::from_bytes([4; 32]);
        let wraps = vec![epoch.wrap(member.public_key())];
        let good = SpaceEntryBuilder::genesis([2; 32], [3; 32], epoch.id())
            .op(SpaceOp::start(Profile::FILES))
            .wraps(&wraps)
            .sign(&device)
            .unwrap();
        let inner = good.try_signed().unwrap().inner().clone();
        let bare_start = Record::new()
            .with(0, 1u32)
            .with(1, Profile::FILES.to_value());
        for (what, ops) in [
            ("a start with no record", Value::list([bare_start])),
            ("no start", Value::list(Vec::<Value>::new())),
        ] {
            let mut obj = SignedObject::new(inner.clone().with(5, ops));
            device.sign_object(&mut obj);
            let bytes = obj.encode();
            assert!(
                matches!(
                    SpaceEntry::decode(&bytes),
                    Err(Error::Malformed("a genesis names its protocol"))
                ),
                "{what}"
            );
            let sealed = SealedEntry::seal_bytes(bytes, &epoch, Some(wraps.clone())).unwrap();
            let sealed = SealedEntry::decode(&sealed.encode()).unwrap();
            assert!(
                matches!(
                    sealed.open(&Keyring::new(), &[&member]),
                    Err(Error::Malformed("a genesis names its protocol"))
                ),
                "{what}"
            );
            assert_eq!(
                sealed.held_genesis(&Keyring::new(), &[&member]),
                None,
                "{what}"
            );
        }
        // the builder makes none
        let made = SpaceEntryBuilder::genesis([2; 32], [3; 32], epoch.id())
            .op(SpaceOp::from_record(
                Record::new().with(0, 1u32).with(1, 2u32),
            ))
            .wraps(&wraps)
            .sign(&device);
        assert!(made.is_err());
        // an entry after the genesis names none, and is read
        let later = SpaceEntryBuilder::new(good.id(), &[good.id()], [2; 32], [3; 32], epoch.id())
            .op(SpaceOp::create(
                NodeKind::Uint(1),
                crate::ROOT,
                "x",
                Record::new(),
            ))
            .sign(&device)
            .unwrap();
        assert!(SpaceEntry::decode(&later.try_signed().unwrap().encode()).is_ok());
    }

    #[test]
    fn seal_open_and_tamper() {
        let device = SigningKey::from_seed(&[1; 32]);
        let member = HybridKeyPair::from_seed(b"member");
        let epoch = EpochKey::from_bytes([7; 32]);
        let wraps = vec![epoch.wrap(member.public_key())];
        let e = SpaceEntryBuilder::genesis([2; 32], [3; 32], epoch.id())
            .op(SpaceOp::start(Profile::FILES))
            .wraps(&wraps)
            .time(5)
            .extra_field(20, "future")
            .sign(&device)
            .unwrap();
        let s = SealedEntry::seal(&e, &epoch, Some(wraps.clone())).unwrap();
        let bytes = s.encode();
        let back = SealedEntry::decode(&bytes).unwrap();
        assert_eq!(back, s);
        // deterministic: re-sealing gives the same bytes
        assert_eq!(
            SealedEntry::seal(&e, &epoch, Some(wraps.clone()))
                .unwrap()
                .encode(),
            bytes
        );
        let (opened, k) = back.open(&Keyring::new(), &[&member]).unwrap();
        assert_eq!(opened, e);
        assert_eq!(k, epoch);
        assert_eq!(opened.record().text(20).unwrap(), "future");
        assert_eq!(opened.space(), e.id());
        assert_ne!(back.sealed_id(), e.id());
        assert_eq!(opened.profile(), Some(Profile::FILES));
        // without a key or a wrap for us
        let stranger = HybridKeyPair::from_seed(b"x");
        assert_eq!(
            back.open(&Keyring::new(), &[&stranger]),
            Err(Error::NoEpochKey)
        );
        // the wraps cannot be swapped
        let mut r = Record::decode(&bytes).unwrap();
        r.insert(
            4,
            Value::list([epoch.wrap(stranger.public_key()).to_record()]),
        );
        let swapped = SealedEntry::decode(&r.encode()).unwrap();
        let mut ring = Keyring::new();
        ring.add(epoch.clone());
        assert_eq!(swapped.open(&ring, &[]), Err(Error::Mismatch("wraps hash")));
        // the ciphertext cannot be changed
        let mut r = Record::decode(&bytes).unwrap();
        let mut ct = r.bytes(3).unwrap().to_vec();
        ct[0] ^= 1;
        r.insert(3, ct);
        assert_eq!(
            SealedEntry::decode(&r.encode()).unwrap().open(&ring, &[]),
            Err(Error::Decrypt)
        );
        // nothing can be added to a wrap either: the entry binds the list
        // as it is carried
        let mut r = Record::decode(&bytes).unwrap();
        let padded = wraps[0].to_record().with(9, "more");
        r.insert(4, Value::list([padded]));
        let padded = SealedEntry::decode(&r.encode()).unwrap();
        assert_eq!(padded.open(&ring, &[]), Err(Error::Mismatch("wraps hash")));
        // wraps with nothing in the entry to bind them, and the reverse
        let bare = SpaceEntryBuilder::genesis([2; 32], [3; 32], epoch.id())
            .op(SpaceOp::start(Profile::FILES))
            .sign(&device)
            .unwrap();
        let bare = SealedEntry::seal(&bare, &epoch, None).unwrap();
        let mut r = Record::decode(&bare.encode()).unwrap();
        r.insert(4, Value::list([wraps[0].to_record()]));
        let given = SealedEntry::decode(&r.encode()).unwrap();
        assert_eq!(given.open(&ring, &[]), Err(Error::Mismatch("wraps hash")));
        let mut r = Record::decode(&bytes).unwrap();
        r.remove(4);
        let taken = SealedEntry::decode(&r.encode()).unwrap();
        assert_eq!(taken.open(&ring, &[]), Err(Error::Mismatch("wraps hash")));
    }

    #[test]
    fn what_any_holder_rejects() {
        // A holder that cannot open an entry still refuses one that holds a
        // field its table does not define, since nothing would bind it, and
        // field 5, the open key of a public space, now retired (D102).
        let device = SigningKey::from_seed(&[1; 32]);
        let epoch = EpochKey::from_bytes([7; 32]);
        let e = SpaceEntryBuilder::genesis([2; 32], [3; 32], epoch.id())
            .op(SpaceOp::start(Profile::FILES))
            .sign(&device)
            .unwrap();
        let sealed = SealedEntry::seal(&e, &epoch, None).unwrap();
        let bytes = sealed.encode();
        SealedEntry::decode(&bytes).unwrap();
        let mut r = Record::decode(&bytes).unwrap();
        r.insert(6, "nothing binds this");
        assert_eq!(
            SealedEntry::decode(&r.encode()),
            Err(Error::Malformed(
                "a sealed entry holds only its five fields"
            ))
        );
        // the key in the clear, even the right one, as a public space had it
        for key in [*epoch.bytes(), [8u8; 32]] {
            let mut r = Record::decode(&bytes).unwrap();
            r.insert(5, key);
            assert_eq!(
                SealedEntry::decode(&r.encode()),
                Err(Error::Malformed(
                    "a sealed entry holds only its five fields"
                ))
            );
        }
        // and nobody opens an entry without its key
        assert_eq!(sealed.open(&Keyring::new(), &[]), Err(Error::NoEpochKey));
    }

    #[test]
    fn the_nonce_follows_from_what_is_sealed() {
        // The nonce is derived from the whole signed object, so no two
        // plaintexts are sealed under one nonce: the same body under
        // another key, or the same entry signed again, gets another.
        let (a, b) = (
            SigningKey::from_seed(&[1; 32]),
            SigningKey::from_seed(&[2; 32]),
        );
        let epoch = EpochKey::from_bytes([7; 32]);
        let entry = |key: &SigningKey| {
            SpaceEntryBuilder::new([9; 32], &[[8; 32]], [2; 32], [3; 32], epoch.id())
                .op(SpaceOp::leave())
                .sign(key)
                .unwrap()
        };
        let (by_a, by_b) = (entry(&a), entry(&b));
        assert_eq!(by_a.record(), by_b.record());
        assert_ne!(by_a.id(), by_b.id());
        let again = {
            let mut obj = by_a.signed().clone();
            let signature = a.sign_salted(&obj.signing_message(), &[4; 32]);
            obj.add_signature(cardinal_encoding::ObjectSignature::new(
                a.public_key(),
                signature,
            ));
            SpaceEntry::from_signed(obj).unwrap()
        };
        assert_eq!(again.id(), by_a.id());
        let seal = |e: &SpaceEntry| SealedEntry::seal(e, &epoch, None).unwrap();
        let nonce = |s: &SealedEntry| s.record.bytes_n::<24>(2).unwrap();
        let (sa, sb, sagain) = (seal(&by_a), seal(&by_b), seal(&again));
        assert!(nonce(&sa) != nonce(&sb) && nonce(&sa) != nonce(&sagain));
        assert_eq!(seal(&by_a).encode(), sa.encode());
        assert_eq!(sagain.open_with(&epoch).unwrap().id(), by_a.id());
        // a nonce that is not the one derived from what the entry opens to:
        // the entry sealed properly under a nonce someone else chose
        let k = epoch.entry_key();
        let chosen = [5u8; 24];
        let ct = xchacha20poly1305_encrypt(&k, &chosen, &aad(&epoch.id(), &chosen), &by_a.encode());
        let r = Record::new()
            .with(0, SEALED_ENTRY as u32)
            .with(1, epoch.id())
            .with(2, chosen)
            .with(3, ct);
        let forged = SealedEntry::decode(&r.encode()).unwrap();
        assert_eq!(forged.open_with(&epoch), Err(Error::Mismatch("nonce")));
    }

    /// V7 (`spaces.md#control-operations`). An op is what its table says
    /// only if it is written as the table says: every field the table
    /// gives it has the type the table gives, a field marked display only
    /// included, and a field it must have is there. One that is not so is
    /// an op nobody defined. Keys the table does not list change nothing.
    #[test]
    fn an_op_is_what_its_table_says_only_if_written_so() {
        let op = |n: u32| Record::new().with(0, n);
        let not_that_op = |r: Record, n: u64, what: &str| {
            let body = SpaceOp::from_record(r).body().clone();
            assert_eq!(body, SpaceOpBody::Unknown { number: Some(n) }, "{what}");
        };
        let who = [7u8; 32];
        let reach = [3u8; 16];
        let add = || op(2).with(1, who).with(2, 1u32);
        not_that_op(add().with(3, "an agent"), 2, "add_member, agent of");
        not_that_op(add().with(3, vec![1u8; 31]), 2, "add_member, agent of");
        not_that_op(op(2).with(1, who), 2, "add_member with no role");
        let succeed = || {
            op(8)
                .with(1, [9u8; 32])
                .with(2, Value::list(std::iter::empty::<Value>()))
                .with(4, [8u8; 32])
        };
        not_that_op(succeed().with(2, "left out"), 8, "succeed, left out");
        not_that_op(
            succeed().with(2, Value::list(["x"])),
            8,
            "succeed, left out",
        );
        // field 3, the public address, is retired (D102): read as unknown
        assert!(matches!(
            SpaceOp::from_record(succeed().with(3, 5u32)).body(),
            SpaceOpBody::Succeed { .. }
        ));
        let set = || op(33).with(1, reach).with(2, 1u32);
        not_that_op(op(33).with(1, reach).with(2, "key"), 33, "set, key");
        not_that_op(op(33).with(1, reach), 33, "set with no key");
        not_that_op(set().with(4, 2u32), 33, "set, beside");
        not_that_op(op(35).with(1, reach).with(2, "yes"), 35, "delete, beside");
        // S10: `checkpoint` has three fields, typed like any other's.
        let ids = Value::list([Value::from([1u8; 32])]);
        let blob = Record::new()
            .with(1, [2u8; 32])
            .with(2, [3u8; 32])
            .with(3, 10u32)
            .with(4, 0u32);
        let whole = op(37).with(1, ids).with(2, [4u8; 32]).with(3, blob);
        assert!(matches!(
            SpaceOp::from_record(whole.clone()).body(),
            SpaceOpBody::Checkpoint { .. }
        ));
        // fields 2 and 3 are always there, the frontier may be left out
        // (D203 #2)
        let mut no_frontier = whole.clone();
        no_frontier.remove(1);
        assert!(matches!(
            SpaceOp::from_record(no_frontier).body(),
            SpaceOpBody::Checkpoint { .. }
        ));
        not_that_op(op(37), 37, "checkpoint, nothing");
        let read = SpaceOp::checkpoint(&[[1u8; 32]], [4u8; 32]);
        assert!(matches!(
            read.body(),
            SpaceOpBody::Checkpoint { frontier, root: Some(r), blob: Some(_) }
                if frontier == &vec![[1u8; 32]] && *r == [4u8; 32]
        ));
        let whole = || whole.clone();
        not_that_op(whole().with(1, "x"), 37, "checkpoint, frontier");
        let short = Value::list([Value::from([1u8; 31])]);
        not_that_op(whole().with(1, short), 37, "checkpoint, frontier");
        not_that_op(whole().with(2, [4u8; 31]), 37, "checkpoint, state root");
        not_that_op(whole().with(2, 4u32), 37, "checkpoint, state root");
        not_that_op(whole().with(3, "a blob"), 37, "checkpoint, state blob");
        let no_key = Record::new().with(1, [2u8; 32]).with(3, 10u32);
        not_that_op(whole().with(3, no_key), 37, "checkpoint, state blob");
        let start = || op(1).with(1, 2u32);
        not_that_op(start().with(5, 7u32), 1, "start, protocol");
        not_that_op(op(1), 1, "start with no profile");
        not_that_op(start(), 1, "start with no protocol record");
        // `set_policy` (6) and `set_protocol` (9) are retired (D111, D112):
        // ops nobody defined, however they are written
        for n in [6u32, 9] {
            let record = Record::new().with(1, [0u8; 32]);
            for r in [op(n), op(n).with(1, record)] {
                assert!(matches!(
                    SpaceOp::from_record(r).body(),
                    SpaceOpBody::Unknown { number: Some(x) } if *x == u64::from(n)
                ));
            }
        }
        assert!(matches!(
            SpaceOp::from_record(Record::new().with(0, [3u8; 32])).body(),
            SpaceOpBody::Unknown { number: None }
        ));
        not_that_op(
            op(7).with(2, Value::list([[1u8; 32]])),
            7,
            "keep with no key",
        );
        not_that_op(op(5).with(1, "keys"), 5, "rotate");
        // Written as the table says, each is that op, and a key the table
        // does not list changes nothing.
        let is = |r: Record| !matches!(SpaceOp::from_record(r).body(), SpaceOpBody::Unknown { .. });
        assert!(is(add()) && is(add().with(3, who)) && is(add().with(20, "more")));
        assert!(is(succeed()) && is(succeed().with(2, Value::list([who]))));
        assert!(is(set()) && is(set().with(4, true)) && is(set().with(3, "v").with(9, 1u32)));
        assert!(is(start().with(5, draft_protocol())) && is(op(4).with(1, "x")));
        // A boolean is true or left out: a 0 makes it an op nobody defined.
        let kept = || {
            let list = Value::list([[1u8; 32]]);
            op(7).with(1, vec![2u8; 32]).with(2, list)
        };
        let deleted = || op(35).with(1, vec![1u8; 16]);
        for (r, field) in [
            (start().with(5, draft_protocol()), 9),
            (kept(), 3),
            (kept(), 4),
            (set(), 4),
            (deleted(), 2),
        ] {
            assert!(is(r.clone()) && is(r.clone().with(field, true)), "{field}");
            assert!(!is(r.with(field, false)), "{field}");
        }
        // An entry is malformed, and rejected, if a parent is listed twice
        // or an item of its op list is not a record.
        let key = SigningKey::from_seed(&[7; 32]);
        let once = SpaceEntryBuilder::new([1; 32], &[[2; 32]], [3; 32], [4; 32], [5; 16])
            .sign(&key)
            .unwrap();
        let signed_with = |field: u64, v: Value| {
            let mut body = once.record().clone();
            body.insert(field, v);
            let mut obj = SignedObject::new(body);
            key.sign_object(&mut obj);
            SpaceEntry::from_signed(obj)
        };
        let parent = Value::from([2u8; 32]);
        assert!(signed_with(2, Value::list([parent.clone()])).is_ok());
        assert!(signed_with(2, Value::list([parent.clone(), parent])).is_err());
        assert!(signed_with(5, Value::list(["not a record"])).is_err());
        assert!(signed_with(5, Value::list([Record::new()])).is_ok());
        // No ops is an empty list; an entry without the list is malformed.
        assert!(once.record().list(5).unwrap().is_empty());
        let mut without = once.record().clone();
        without.remove(5);
        let mut obj = SignedObject::new(without);
        key.sign_object(&mut obj);
        assert!(SpaceEntry::from_signed(obj).is_err());
    }

    /// An index means something only in an entry: it is the place of an
    /// op of that entry. An op read on its own that holds one names no
    /// parent, and is read again in its place when the entry is built.
    #[test]
    fn an_index_names_nothing_outside_an_entry() {
        let under = SpaceOp::create_under(NodeKind::Uint(1), 0, "inner", Record::new());
        assert_eq!(*under.body(), SpaceOpBody::Unknown { number: Some(32) });
        let moved = SpaceOp::mv_under([1; 16], 0, "moved");
        assert_eq!(*moved.body(), SpaceOpBody::Unknown { number: Some(34) });
        let key = SigningKey::from_seed(&[7; 32]);
        let first = SpaceOp::create(NodeKind::Uint(1), [0; 16], "outer", Record::new());
        let e = SpaceEntryBuilder::new([1; 32], &[[2; 32]], [3; 32], [4; 32], [5; 16])
            .ops([first, under.clone(), moved])
            .sign(&key)
            .unwrap();
        let outer = derived_id(&e.id(), 0);
        match (e.ops()[1].body(), e.ops()[2].body()) {
            (SpaceOpBody::Create { parent: a, .. }, SpaceOpBody::Move { parent: b, .. }) => {
                assert_eq!((*a, *b), (outer, outer));
            }
            other => panic!("{other:?}"),
        }
        // the op's record is what was written, index and all
        assert_eq!(e.ops()[1].record(), under.record());
        assert_eq!(e.ops()[1].record().get(2), Some(&Value::from(0u32)));
    }

    #[test]
    fn op_round_trip() {
        let ops = [
            SpaceOp::create(
                NodeKind::Uint(2),
                [0; 16],
                "a.txt",
                Record::new().with(2, 0o644u32),
            ),
            SpaceOp::set([1; 16], 1, Some(Value::from(vec![1u8, 2]))),
            SpaceOp::set([1; 16], 1, None),
            SpaceOp::mv([1; 16], [2; 16], "b"),
            SpaceOp::delete([1; 16]),
            SpaceOp::restore([1; 16]),
            SpaceOp::keep([4; 32], &[[5; 32]]),
            SpaceOp::leave(),
            SpaceOp::rotate(&[&EpochKey::from_bytes([1; 32])]),
            SpaceOp::add_member([7; 32], WRITER),
            SpaceOp::add_agent([7; 32], READER, [8; 32]),
            SpaceOp::succeed_naming([9; 32], &[], [0; 32]),
            SpaceOp::succeed_naming([9; 32], &[[7; 32]], [0; 32]),
            SpaceOp::hand_on_naming([9; 32], &[], [0; 32], Some([7; 32])),
            SpaceOp::hand_on_naming([9; 32], &[], [0; 32], None),
            SpaceOp::start(Profile::RELATIONSHIP),
            SpaceOp::set_beside([1; 16], 1, Some(Value::from("x"))),
            SpaceOp::delete_beside([1; 16]),
        ];
        for op in ops {
            let back = SpaceOp::from_record(Record::decode(&op.record().encode()).unwrap());
            assert_eq!(back, op);
            assert!(
                !matches!(back.body(), SpaceOpBody::Unknown { .. }),
                "{op:?}"
            );
        }
    }

    /// D197 (`spaces.md#control-operations`): a space op, control or
    /// state, is what its table says only with every field its row gives,
    /// of the row's type. An empty name or list is written empty, and
    /// absent is not empty. Only a boolean, a retired field, and a field
    /// whose row says when it is absent may be left out.
    #[test]
    fn a_space_op_missing_a_field_its_row_gives_is_nobody_defined() {
        let unknown =
            |r: Record| matches!(SpaceOp::from_record(r).body(), SpaceOpBody::Unknown { .. });
        let without = |op: &SpaceOp, k: u64| {
            let mut r = op.record().clone();
            r.remove(k);
            r
        };
        // what this software writes has every field, empty where empty
        let end = SpaceOp::succeed_naming([4; 32], &[], [8; 32]);
        assert!(end.record().contains(2) && end.record().contains(4));
        assert!(!unknown(end.record().clone()));
        assert!(
            unknown(without(&end, 2)),
            "succeed without who it leaves out"
        );
        assert!(unknown(without(&end, 4)), "succeed without its genesis");
        // field 5, the new owner (D334): an id, or empty for none
        let on = |v: Value| end.record().clone().with(5, v);
        assert!(!unknown(on(Value::from([7u8; 32]))));
        assert!(!unknown(on(Value::from(Vec::<u8>::new()))));
        assert!(unknown(on(Value::from(vec![7u8; 31]))), "half an id");
        assert!(unknown(on(Value::from(0u32))), "not bytes");
        let made = SpaceOp::create(NodeKind::Uint(2), [0; 16], "", Record::new());
        assert!(made.record().contains(3) && made.record().contains(4));
        assert!(unknown(without(&made, 3)), "create without a name");
        assert!(unknown(without(&made, 4)), "create without fields");
        assert!(unknown(without(&SpaceOp::mv([1; 16], [2; 16], ""), 3)));
        assert!(unknown(without(&SpaceOp::keep([4; 32], &[]), 2)));
        assert!(unknown(without(&SpaceOp::rotate(&[]), 1)));
        // a logs-judged-with record of a successor's start without its heads
        let from = Succession {
            succeeds: Some([3; 32]),
            initial_state: Some(Record::new().with(1, 1u32)),
            cut: vec![[4; 32]],
            judged_with: vec![([5; 32], vec![])],
            fresh_start: false,
        };
        let start = SpaceOp::start_with(Profile::RELATIONSHIP, draft_protocol(), &from);
        assert!(!unknown(start.record().clone()));
        let mut r = start.record().clone();
        r.insert(
            8,
            Value::list([Value::from(Record::new().with(1, [5u8; 32]))]),
        );
        assert!(unknown(r), "judged with, without heads");
        // what may be left out: a boolean, a value to clear, an agent's
        // field, a start's succession fields where it succeeds none, and a
        // checkpoint's frontier (D203 #2)
        for op in [
            SpaceOp::set([1; 16], 1, None),
            SpaceOp::delete([1; 16]),
            SpaceOp::add_member([7; 32], WRITER),
            SpaceOp::start(Profile::RELATIONSHIP),
        ] {
            assert!(!unknown(op.record().clone()), "{op:?}");
        }
        let blob = crate::files::BlobRef {
            id: [4; 32],
            key: [5; 32],
            size: 9,
            levels: 0,
        }
        .to_record();
        let checkpoint = |r: Record| r.with(0, 37u32);
        assert!(!unknown(checkpoint(
            Record::new().with(2, [3u8; 32]).with(3, blob.clone())
        )));
        assert!(unknown(checkpoint(Record::new().with(3, blob))), "no root");
        assert!(
            unknown(checkpoint(Record::new().with(2, [3u8; 32]))),
            "no blob"
        );
        assert!(unknown(Record::new().with(0, 37u32)));
    }

    #[test]
    fn start_says_where_a_successor_comes_from() {
        let from = Succession {
            succeeds: Some([1; 32]),
            initial_state: Some(Record::new().with(1, 5u32)),
            cut: vec![[2; 32], [3; 32]],
            judged_with: vec![([6; 32], vec![[7; 32], [8; 32]]), ([9; 32], vec![])],
            fresh_start: true,
        };
        let protocol = Record::new().with(1, [0u8; 32]);
        let op = SpaceOp::start_with(Profile::Core(4), protocol.clone(), &from);
        // every field is written under its own key; 2 and 7 are retired
        // (D111, D106)
        for key in 1..=9 {
            assert_eq!(
                op.record().contains(key),
                key != 2 && key != 7,
                "field {key}"
            );
        }
        // one written before, with the old keys, reads as if it had none
        let mut old = op.record().clone();
        old.insert(7, Value::list([Value::from("anything")]));
        let SpaceOpBody::Start { succession, .. } = SpaceOp::from_record(old).body().clone() else {
            panic!("a start with field 7 is a start");
        };
        assert_eq!(*succession, from);
        let bytes = op.record().encode();
        let back = SpaceOp::from_record(Record::decode(&bytes).unwrap());
        assert_eq!(back.record().encode(), bytes);
        let SpaceOpBody::Start {
            profile,
            protocol: p,
            succession,
            ..
        } = back.body()
        else {
            panic!("{back:?}");
        };
        assert_eq!((*profile, p), (Profile::Core(4), &protocol));
        assert_eq!(**succession, from);
        // a space that succeeds nothing says none of it, and names the
        // zero base (D116)
        let plain = SpaceOp::start(Profile::FILES);
        assert!((2..=9).all(|k| !plain.record().contains(k) || k == 5));
        assert_eq!(plain.record().record(5).unwrap(), &draft_protocol());
        assert_eq!(
            draft_protocol(),
            Record::new()
                .with(1, [0u8; 32])
                .with(3, cardinal_identity::suites::space_suite_1())
        );
        let SpaceOpBody::Start { succession, .. } = plain.body() else {
            panic!("{plain:?}");
        };
        assert_eq!(**succession, Succession::default());
        // a cut that is not a list of entry ids is not a `start`
        let mut r = op.record().clone();
        r.insert(6, Value::list([Value::from("x")]));
        let bad = SpaceOp::from_record(r);
        assert_eq!(*bad.body(), SpaceOpBody::Unknown { number: Some(1) });
    }

    /// A successor's cut, `start` field 8's items (by identity id) and each
    /// item's entry ids are strictly ascending by their bytes; a `start`
    /// with any of them in another order, or one twice, is malformed, and
    /// a genesis carrying it is refused (D307).
    #[test]
    fn a_start_with_its_lists_out_of_order_is_malformed() {
        let good = Succession {
            succeeds: Some([1; 32]),
            initial_state: Some(Record::new().with(1, 5u32)),
            cut: vec![[2; 32], [3; 32]],
            judged_with: vec![([6; 32], vec![[7; 32], [8; 32]]), ([9; 32], vec![])],
            fresh_start: false,
        };
        let start = |from: &Succession| {
            // written as given: the writer keeps the order it is handed
            let judged = from.judged_with.iter().map(|(who, heads)| {
                Record::new()
                    .with(1, *who)
                    .with(2, id_list(heads.as_slice()))
            });
            Record::new()
                .with(0, 1u32)
                .with(1, Profile::RELATIONSHIP.to_value())
                .with(3, from.succeeds.unwrap())
                .with(4, from.initial_state.clone().unwrap())
                .with(5, draft_protocol())
                .with(6, id_list(&from.cut))
                .with(8, Value::list(judged))
        };
        let read = |r: Record| SpaceOp::from_record(r).body().clone();
        let SpaceOpBody::Start { succession, .. } = read(start(&good)) else {
            panic!("an ordered start is a start");
        };
        assert_eq!(*succession, good);
        let mut cut = good.clone();
        cut.cut.reverse();
        let mut item = good.clone();
        item.judged_with.reverse();
        let mut id = good.clone();
        id.judged_with[0].1.reverse();
        let mut twice = good.clone();
        twice.cut = vec![[2; 32], [2; 32]];
        let mut item_twice = good.clone();
        item_twice.judged_with[1].0 = [6; 32];
        let mut id_twice = good.clone();
        id_twice.judged_with[0].1 = vec![[7; 32], [7; 32]];
        let device = SigningKey::from_seed(&[1; 32]);
        let member = HybridKeyPair::from_seed(b"member");
        let epoch = EpochKey::from_bytes([4; 32]);
        let wraps = vec![epoch.wrap(member.public_key())];
        let inner = SpaceEntryBuilder::genesis([2; 32], [3; 32], epoch.id())
            .op(SpaceOp::start(Profile::RELATIONSHIP))
            .wraps(&wraps)
            .sign(&device)
            .unwrap()
            .try_signed()
            .unwrap()
            .inner()
            .clone();
        let open = |start: Record| {
            let mut obj = SignedObject::new(inner.clone().with(5, Value::list([start])));
            device.sign_object(&mut obj);
            let sealed = SealedEntry::seal_bytes(obj.encode(), &epoch, Some(wraps.clone()))?;
            let sealed = SealedEntry::decode(&sealed.encode())?;
            crate::Space::open_genesis(&sealed, &[&member], None)
        };
        assert!(open(start(&good)).is_ok());
        for (what, bad) in [
            ("a misordered cut", cut),
            ("misordered items", item),
            ("misordered ids within an item", id),
            ("a cut with an entry twice", twice),
            ("an identity twice", item_twice),
            ("an id twice within an item", id_twice),
        ] {
            assert_eq!(
                read(start(&bad)),
                SpaceOpBody::Unknown { number: Some(1) },
                "{what}"
            );
            // a genesis carrying it is refused when the space is opened
            assert_eq!(
                open(start(&bad)).map(|_| ()),
                Err(Error::Malformed("genesis without start")),
                "{what}"
            );
        }
    }

    #[test]
    fn new_fields_are_read_and_kept() {
        let add = SpaceOp::add_agent([1; 32], READER, [2; 32]);
        assert_eq!(
            *add.body(),
            SpaceOpBody::AddMember {
                identity: [1; 32],
                role: READER,
                agent_of: Some([2; 32]),
            }
        );
        let end = SpaceOp::succeed_naming([4; 32], &[[5; 32], [6; 32]], [0; 32]);
        assert_eq!(
            *end.body(),
            SpaceOpBody::Succeed {
                successor: [4; 32],
                left_out: vec![[5; 32], [6; 32]],
                genesis: [0; 32],
                new_owner: None,
            }
        );
        // field 4, the sealed id of its genesis (D174)
        let end = SpaceOp::succeed_naming([4; 32], &[], [8; 32]);
        assert_eq!(end.record().bytes_n::<32>(4).unwrap(), [8; 32]);
        assert!(matches!(
            end.body(),
            SpaceOpBody::Succeed { genesis: g, .. } if *g == [8; 32]
        ));
        // field 5 of a create, which a version before D106 wrote when it
        // posted work again, is read as unknown: the node is a new node
        let plain = SpaceOp::create(NodeKind::Uint(2), [0; 16], "a", Record::new());
        assert!(!plain.record().contains(5));
        let mut again = plain.record().clone();
        again.insert(5, Value::list([Value::from([7u8; 16])]));
        assert!(matches!(
            SpaceOp::from_record(again).body(),
            SpaceOpBody::Create { name, .. } if name == "a"
        ));
        assert!(matches!(
            SpaceOp::set_beside([1; 16], 1, None).body(),
            SpaceOpBody::Set {
                beside: true,
                value: None,
                ..
            }
        ));
        assert!(matches!(
            SpaceOp::set([1; 16], 1, None).body(),
            SpaceOpBody::Set { beside: false, .. }
        ));
        assert!(matches!(
            SpaceOp::delete_beside([1; 16]).body(),
            SpaceOpBody::Delete { beside: true, .. }
        ));
        assert!(!SpaceOp::delete([1; 16]).record().contains(2));
        // `leave` has no fields; one that carries some is still a `leave`,
        // and they are kept (what used to be `remove_member` reads so)
        let old = Record::new().with(0, 4u32).with(1, [6u8; 16]);
        let leave = SpaceOp::from_record(old.clone());
        assert_eq!(*leave.body(), SpaceOpBody::Leave);
        assert_eq!(*leave.record(), old);
        assert_eq!(SpaceOp::leave().record().len(), 1);
    }

    #[test]
    fn field_9_is_reserved() {
        // An entry no longer names a membership. One that carries field 9
        // is an entry with a field this implementation does not know: read,
        // and kept as it was signed.
        let device = SigningKey::from_seed(&[1; 32]);
        let with = SpaceEntryBuilder::new([1; 32], &[[2; 32]], [3; 32], [4; 32], [5; 16])
            .extra_field(9, [6u8; 16])
            .sign(&device)
            .unwrap();
        let back = SpaceEntry::decode(&with.encode()).unwrap();
        assert_eq!(back.id(), with.id());
        assert_eq!(back.record().bytes_n::<16>(9).unwrap(), [6; 16]);
        let without = SpaceEntryBuilder::new([1; 32], &[[2; 32]], [3; 32], [4; 32], [5; 16])
            .sign(&device)
            .unwrap();
        assert!(!without.record().contains(9));
        assert_ne!(without.id(), with.id());
    }

    /// D176 #4: a checkpoint's frontier, when given, is its entry's own
    /// parents, in any order; any other makes the op malformed: not that
    /// op, as one whose fields are not as its table types them.
    #[test]
    fn a_checkpoints_frontier_is_its_entrys_parents() {
        let device = SigningKey::from_seed(&[1; 32]);
        let on = |parents: &[[u8; 32]], frontier: &[[u8; 32]]| {
            let e = SpaceEntryBuilder::new([1; 32], parents, [3; 32], [4; 32], [5; 16])
                .op(SpaceOp::checkpoint(frontier, [9; 32]))
                .sign(&device)
                .unwrap();
            SpaceEntry::decode(&e.encode()).unwrap().ops()[0]
                .body()
                .clone()
        };
        let is = |b: SpaceOpBody| matches!(b, SpaceOpBody::Checkpoint { .. });
        assert!(is(on(&[[2; 32], [3; 32]], &[[3; 32], [2; 32]])));
        assert!(!is(on(&[[2; 32], [3; 32]], &[[2; 32]])));
        assert!(!is(on(&[[2; 32]], &[[2; 32], [4; 32]])));
        assert_eq!(
            on(&[[2; 32]], &[[5; 32]]),
            SpaceOpBody::Unknown { number: Some(37) }
        );
    }

    /// `spaces.md#entries-and-sealed-entries` and `#control-operations`:
    /// the base's malformed-entry rules, each on an entry otherwise right.
    /// An entry has exactly one signature; one with field 1 and not field
    /// 2, or field 2 and not field 1, is malformed; so is one that lists a
    /// parent twice, or has an op item that is not a record. Each is
    /// refused read on its own and opened from its sealed entry alike.
    #[test]
    fn the_base_malformed_entry_rules() {
        let device = SigningKey::from_seed(&[1; 32]);
        let other = SigningKey::from_seed(&[2; 32]);
        let member = HybridKeyPair::from_seed(b"member");
        let epoch = EpochKey::from_bytes([4; 32]);
        let wraps = vec![epoch.wrap(member.public_key())];
        let genesis = SpaceEntryBuilder::genesis([2; 32], [3; 32], epoch.id())
            .op(SpaceOp::start(Profile::FILES))
            .wraps(&wraps)
            .sign(&device)
            .unwrap();
        let later =
            SpaceEntryBuilder::new(genesis.id(), &[genesis.id()], [2; 32], [3; 32], epoch.id())
                .op(SpaceOp::create(
                    NodeKind::Uint(1),
                    crate::ROOT,
                    "x",
                    Record::new(),
                ))
                .sign(&device)
                .unwrap();
        let g = genesis.try_signed().unwrap().inner().clone();
        let l = later.try_signed().unwrap().inner().clone();
        let mut ring = Keyring::new();
        ring.add(epoch.clone());
        // Signed by `keys`, read on its own and opened from its sealed
        // entry, with the wraps where the record binds them.
        let read = |inner: &Record, keys: &[&SigningKey]| {
            let mut obj = SignedObject::new(inner.clone());
            cardinal_crypto::sign_object(&mut obj, keys);
            let bytes = obj.encode();
            let alone = SpaceEntry::decode(&bytes);
            let w = inner.contains(8).then(|| wraps.clone());
            let sealed = SealedEntry::seal_bytes(bytes, &epoch, w).unwrap();
            let sealed = SealedEntry::decode(&sealed.encode()).unwrap();
            let opened = sealed.open(&ring, &[&member]).map(|(e, _)| e);
            assert_eq!(alone, opened, "read alone and opened agree");
            alone
        };
        // as written, both are read
        assert_eq!(read(&g, &[&device]).unwrap().id(), genesis.id());
        assert_eq!(read(&l, &[&device]).unwrap().id(), later.id());
        let refused = |what: &str, inner: Record, keys: &[&SigningKey], why: &'static str| {
            assert_eq!(read(&inner, keys), Err(Error::Malformed(why)), "{what}");
        };
        // exactly one signature
        let one = "an entry has exactly one signature";
        // with none it is no signed object at all (D176)
        assert!(read(&l, &[]).is_err(), "no signature");
        refused("two signatures", l.clone(), &[&device, &other], one);
        refused("a genesis signed twice", g.clone(), &[&device, &other], one);
        // field 1 without field 2, as absent or as an empty list
        let mut no_parents = l.clone();
        no_parents.remove(2);
        let parents = "a non-genesis entry has parents";
        refused("space, no parents", no_parents, &[&device], parents);
        let empty = l.clone().with(2, Value::list(Vec::<Value>::new()));
        refused("space, empty parents", empty, &[&device], parents);
        // field 2 without field 1: in a genesis, and in an entry that names
        // no space (which is no genesis either: it has no `start`)
        let with_parents = g.clone().with(2, Value::list([Value::from([9u8; 32])]));
        refused(
            "a genesis with parents",
            with_parents,
            &[&device],
            "genesis has no parents",
        );
        let mut no_space = l.clone();
        no_space.remove(1);
        assert!(
            matches!(read(&no_space, &[&device]), Err(Error::Malformed(_))),
            "parents, no space"
        );
        // a parent listed twice, beside another or alone
        let p = genesis.id();
        for list in [vec![p, p], vec![p, [7; 32], p]] {
            let twice = l
                .clone()
                .with(2, Value::list(list.iter().map(|x| Value::from(*x))));
            refused("a parent twice", twice, &[&device], "repeated parent");
        }
        // an op item that is not a record, first or after a good op
        let good_op = l.list(5).unwrap()[0].clone();
        for (what, items) in [
            ("a uint", vec![Value::from(1u32)]),
            ("bytes", vec![Value::from([1u8; 16])]),
            ("a list", vec![Value::list([Value::from(1u32)])]),
            ("after a good op", vec![good_op, Value::from("x")]),
        ] {
            let ops = l.clone().with(5, Value::list(items));
            refused(what, ops, &[&device], "an op is a record");
        }
        let start = g.list(5).unwrap()[0].clone();
        let ops = g.clone().with(5, Value::list([start, Value::from(3u32)]));
        refused("in a genesis", ops, &[&device], "an op is a record");
    }

    /// `spaces.md#entries-and-sealed-entries`: a sealed entry MUST NOT
    /// exceed 256 KiB. One of exactly 256 KiB is sealed, read and opened;
    /// one byte more is neither written nor read.
    #[test]
    fn a_sealed_entry_is_at_most_256_kib() {
        let device = SigningKey::from_seed(&[1; 32]);
        let epoch = EpochKey::from_bytes([4; 32]);
        let mut ring = Keyring::new();
        ring.add(epoch.clone());
        let plaintext = |pad: usize| {
            SpaceEntryBuilder::new([1; 32], &[[2; 32]], [3; 32], [4; 32], epoch.id())
                .extra_field(20, vec![0u8; pad])
                .sign(&device)
                .unwrap()
                .try_signed()
                .unwrap()
                .encode()
        };
        // what sealing `pad` bytes of padding comes to, without the limit
        let size = |pad: usize| {
            let pt = plaintext(pad);
            let k = epoch.entry_key();
            let nonce = nonce_for(&k, &pt);
            let ct = xchacha20poly1305_encrypt(&k, &nonce, &aad(&epoch.id(), &nonce), &pt);
            Record::new()
                .with(0, SEALED_ENTRY as u32)
                .with(1, epoch.id())
                .with(2, nonce)
                .with(3, ct)
                .encode()
                .len()
        };
        let mut pad = 200_000;
        while size(pad) != MAX_SEALED_SIZE {
            let s = size(pad);
            assert!(s.abs_diff(MAX_SEALED_SIZE) < 100_000);
            pad = if s < MAX_SEALED_SIZE {
                pad + (MAX_SEALED_SIZE - s)
            } else {
                pad - 1
            };
        }
        assert_eq!(MAX_SEALED_SIZE, 256 * 1024);
        let at = SealedEntry::seal_bytes(plaintext(pad), &epoch, None).unwrap();
        let bytes = at.encode();
        assert_eq!(bytes.len(), 256 * 1024);
        let back = SealedEntry::decode(&bytes).unwrap();
        assert!(back.open(&ring, &[]).is_ok());
        // one byte more: not written
        assert_eq!(size(pad + 1), MAX_SEALED_SIZE + 1);
        assert_eq!(
            SealedEntry::seal_bytes(plaintext(pad + 1), &epoch, None),
            Err(Error::TooLarge)
        );
        // nor read, as another implementation might have written it
        let pt = plaintext(pad + 1);
        let k = epoch.entry_key();
        let nonce = nonce_for(&k, &pt);
        let ct = xchacha20poly1305_encrypt(&k, &nonce, &aad(&epoch.id(), &nonce), &pt);
        let over = Record::new()
            .with(0, SEALED_ENTRY as u32)
            .with(1, epoch.id())
            .with(2, nonce)
            .with(3, ct)
            .encode();
        assert_eq!(over.len(), 256 * 1024 + 1);
        assert_eq!(SealedEntry::decode(&over), Err(Error::TooLarge));
    }
}
