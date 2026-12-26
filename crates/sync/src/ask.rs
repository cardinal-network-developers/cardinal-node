//! Asking about chunks and indexes without moving them
//! (`sync.md#asking-without-moving`): `held`, a claim, and `prove`, which
//! only someone who holds the chunk can check.

use cardinal_encoding::{DecodeError, Record, SchemaError, Value};

use crate::{BlobRequest, Id, SyncError, MAX_BLOB_REQUEST};

/// What a device is to a piece, for the person it answers for
/// (`blobs.md#whose-copy-it-is`), in the order `held` numbers them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Standing {
    /// Not held: always a safe answer, since it makes others keep more.
    NotHeld = 0,
    /// Fetched only to open it.
    Viewer = 1,
    /// Means to go on holding it.
    Keeper = 2,
    /// Keeps it and everything beneath it.
    KeeperOfAll = 3,
}

impl Standing {
    /// Whether it means to go on holding the piece.
    pub fn keeps(self) -> bool {
        self >= Standing::Keeper
    }

    fn from_u64(n: u64) -> Option<Standing> {
        Some(match n {
            0 => Standing::NotHeld,
            1 => Standing::Viewer,
            2 => Standing::Keeper,
            3 => Standing::KeeperOfAll,
            _ => return None,
        })
    }
}

/// A request on the `blob` service.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BlobAsk {
    /// Op 1: the pieces themselves.
    Fetch(BlobRequest),
    /// Op 3: which of these are held.
    Held(Vec<Id>),
    /// Op 5: proof that these are held, over a nonce.
    Prove {
        /// 32 random bytes, new each time.
        nonce: [u8; 32],
        /// At most [`MAX_BLOB_REQUEST`].
        ids: Vec<Id>,
    },
}

impl BlobAsk {
    /// The record.
    pub fn to_record(&self) -> Record {
        let list = |ids: &[Id]| Value::List(ids.iter().map(|i| Value::from(*i)).collect());
        match self {
            BlobAsk::Fetch(r) => r.to_record(),
            BlobAsk::Held(ids) => Record::new().with(0, 3u64).with(1, list(ids)),
            BlobAsk::Prove { nonce, ids } => Record::new()
                .with(0, 5u64)
                .with(1, *nonce)
                .with(2, list(ids)),
        }
    }

    /// The canonical encoding.
    pub fn encode(&self) -> Vec<u8> {
        self.to_record().encode()
    }

    /// Decodes a request; more than 64 ids is malformed.
    pub fn decode(bytes: &[u8]) -> Result<BlobAsk, SyncError> {
        BlobAsk::from_value(&cardinal_encoding::decode(bytes)?)
    }

    /// Reads a request already decoded, as [`decode`](Self::decode) does:
    /// what is not a record is malformed too.
    pub fn from_value(v: &Value) -> Result<BlobAsk, SyncError> {
        let r = v.as_record().ok_or(DecodeError::NotARecord {
            found: v.type_name(),
        })?;
        match r.uint(0)? {
            1 => Ok(BlobAsk::Fetch(BlobRequest::from_record(r)?)),
            3 => Ok(BlobAsk::Held(ids(r, 1)?)),
            5 => Ok(BlobAsk::Prove {
                nonce: r.bytes_n::<32>(1)?,
                ids: ids(r, 2)?,
            }),
            op => Err(SyncError::UnknownOp(op)),
        }
    }
}

fn ids(r: &Record, key: u64) -> Result<Vec<Id>, SyncError> {
    let list = r.list(key)?;
    if list.len() > MAX_BLOB_REQUEST {
        return Err(SyncError::Malformed("more than 64 ids in a blob request"));
    }
    Ok(list
        .iter()
        .map(|v| {
            v.as_bytes()
                .and_then(|b| Id::try_from(b).ok())
                .ok_or(SchemaError::Invalid("ids must be 32 bytes"))
        })
        .collect::<Result<_, _>>()?)
}

/// The reply to `held`: `{0: 4, 1: list of {1: id, 2: standing}}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldReply(pub Vec<(Id, Standing)>);

impl HeldReply {
    /// The canonical encoding.
    pub fn encode(&self) -> Vec<u8> {
        let items = self.0.iter();
        let items = items.map(|(id, s)| Record::new().with(1, *id).with(2, *s as u64).into());
        Record::new()
            .with(0, 4u64)
            .with(1, Value::List(items.collect()))
            .encode()
    }

    /// Decodes a reply. A standing this device does not know makes it
    /// malformed.
    pub fn decode(bytes: &[u8]) -> Result<HeldReply, SyncError> {
        let r = Record::decode(bytes)?;
        if r.uint(0)? != 4 {
            return Err(SyncError::UnknownOp(r.uint(0)?));
        }
        let items = r.record_list(1)?.into_iter().map(|i| {
            let s = Standing::from_u64(i.uint(2)?).ok_or(SyncError::Malformed("a standing"))?;
            Ok((i.bytes_n::<32>(1)?, s))
        });
        Ok(HeldReply(items.collect::<Result<_, SyncError>>()?))
    }

    /// What was said of `id`: not held where nothing was.
    pub fn of(&self, id: &Id) -> Standing {
        let said = self.0.iter().filter(|(x, _)| x == id).map(|(_, s)| *s);
        said.min().unwrap_or(Standing::NotHeld)
    }
}

/// `BLAKE3.keyed_hash(nonce, ciphertext)`: what `prove` answers.
pub fn proof(nonce: &[u8; 32], ciphertext: &[u8]) -> [u8; 32] {
    *blake3::keyed_hash(nonce, ciphertext).as_bytes()
}

/// One item of a reply to `prove`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProofItem {
    /// `{1: id, 2: proof}`, with `3: 1` where the one who answers is only
    /// a viewer of it.
    Proved {
        /// The piece.
        id: Id,
        /// [`proof`] of its ciphertext.
        proof: [u8; 32],
        /// Only a viewer.
        viewer: bool,
    },
    /// `{1: id, 4: 1}`: not held.
    NotHeld(Id),
}

/// The reply to `prove`: `{0: 6, 1: list}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProveReply(pub Vec<ProofItem>);

impl ProveReply {
    /// The canonical encoding.
    pub fn encode(&self) -> Vec<u8> {
        let items = self.0.iter().map(|i| {
            match i {
                ProofItem::Proved { id, proof, viewer } => Record::new()
                    .with(1, *id)
                    .with(2, *proof)
                    .with_opt(3, viewer.then_some(1u64)),
                ProofItem::NotHeld(id) => Record::new().with(1, *id).with(4, 1u64),
            }
            .into()
        });
        Record::new()
            .with(0, 6u64)
            .with(1, Value::List(items.collect()))
            .encode()
    }

    /// Decodes a reply. Field 3 is 1 or left out, and an item that is
    /// neither a proof nor "not held" is malformed.
    pub fn decode(bytes: &[u8]) -> Result<ProveReply, SyncError> {
        let r = Record::decode(bytes)?;
        if r.uint(0)? != 6 {
            return Err(SyncError::UnknownOp(r.uint(0)?));
        }
        let items = r.record_list(1)?.into_iter().map(|i| {
            let id = i.bytes_n::<32>(1)?;
            let one = |key| match i.opt_uint(key)? {
                None => Ok(false),
                Some(1) => Ok(true),
                Some(_) => Err(SyncError::Malformed("a flag that is not 1")),
            };
            let (viewer, not_held) = (one(3)?, one(4)?);
            match i.opt_bytes(2)? {
                Some(p) if !not_held => Ok(ProofItem::Proved {
                    id,
                    proof: p.try_into().map_err(|_| SyncError::Malformed("a proof"))?,
                    viewer,
                }),
                None if not_held && !viewer => Ok(ProofItem::NotHeld(id)),
                _ => Err(SyncError::Malformed("an item of a proof")),
            }
        });
        Ok(ProveReply(items.collect::<Result<_, SyncError>>()?))
    }

    /// Whether `id` was proved against `ciphertext`, the checker's own
    /// copy, and by whom: a keeper or a viewer. A wrong proof is none.
    pub fn checked(&self, nonce: &[u8; 32], id: &Id, ciphertext: &[u8]) -> Standing {
        let right = proof(nonce, ciphertext);
        for i in &self.0 {
            match i {
                ProofItem::Proved {
                    id: x,
                    proof,
                    viewer,
                } if x == id && *proof == right => {
                    return match viewer {
                        true => Standing::Viewer,
                        false => Standing::Keeper,
                    }
                }
                _ => {}
            }
        }
        Standing::NotHeld
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asks_round_trip_and_are_bounded() {
        let ids = vec![[1; 32], [2; 32]];
        for ask in [
            BlobAsk::Fetch(BlobRequest { ids: ids.clone() }),
            BlobAsk::Held(ids.clone()),
            BlobAsk::Prove {
                nonce: [9; 32],
                ids,
            },
        ] {
            assert_eq!(BlobAsk::decode(&ask.encode()).unwrap(), ask);
        }
        let many = vec![[0; 32]; 65];
        for ask in [
            BlobAsk::Held(many.clone()),
            BlobAsk::Prove {
                nonce: [9; 32],
                ids: many,
            },
        ] {
            assert!(matches!(
                BlobAsk::decode(&ask.encode()),
                Err(SyncError::Malformed(_))
            ));
        }
        let op = |n: u64| Record::new().with(0, n).encode();
        assert!(matches!(
            BlobAsk::decode(&op(7)),
            Err(SyncError::UnknownOp(7))
        ));
    }

    #[test]
    fn a_proof_is_checked_against_the_checkers_own_copy() {
        let (nonce, id, bytes) = ([3; 32], [1; 32], b"a chunk".as_slice());
        let item = |proof, viewer| ProofItem::Proved { id, proof, viewer };
        let of = |i| {
            let r = ProveReply::decode(&ProveReply(vec![i]).encode()).unwrap();
            r.checked(&nonce, &id, bytes)
        };
        assert_eq!(of(item(proof(&nonce, bytes), false)), Standing::Keeper);
        assert_eq!(of(item(proof(&nonce, bytes), true)), Standing::Viewer);
        assert_eq!(of(item(proof(&[4; 32], bytes), false)), Standing::NotHeld);
        assert_eq!(of(item(proof(&nonce, b"other"), false)), Standing::NotHeld);
        assert_eq!(of(ProofItem::NotHeld(id)), Standing::NotHeld);
    }

    #[test]
    fn malformed_items_are_refused() {
        let one = |r: Record| {
            Record::new()
                .with(0, 6u64)
                .with(1, Value::List(vec![r.into()]))
                .encode()
        };
        let id = || Record::new().with(1, [1; 32]);
        for bad in [
            id(),
            id().with(2, [0; 32]).with(4, 1u64),
            id().with(2, [0; 32]).with(3, 0u64),
            id().with(2, [0; 31].to_vec()),
            id().with(3, 1u64).with(4, 1u64),
        ] {
            assert!(ProveReply::decode(&one(bad)).is_err());
        }
        let held = |s: u64| {
            let i = Record::new().with(1, [1; 32]).with(2, s);
            Record::new()
                .with(0, 4u64)
                .with(1, Value::List(vec![i.into()]))
                .encode()
        };
        for (n, s) in [
            (0, Standing::NotHeld),
            (1, Standing::Viewer),
            (2, Standing::Keeper),
            (3, Standing::KeeperOfAll),
        ] {
            let r = HeldReply::decode(&held(n)).unwrap();
            assert_eq!(r.of(&[1; 32]), s);
            assert_eq!(r.of(&[2; 32]), Standing::NotHeld);
            assert_eq!(r.encode(), held(n));
        }
        assert!(HeldReply::decode(&held(4)).is_err());
    }
}
