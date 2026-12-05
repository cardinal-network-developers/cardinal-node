//! What a light holder keeps of a space's history before its checkpoint
//! (`state.md#light-holders`), as this implementation stores it on a
//! device: [`LightParts`] in the base encoding. It is the device's own
//! file, never sent and never signed.
//!
//! The record:
//!
//! | Key | Field |
//! |---|---|
//! | 1 | frontier: list of entry ids |
//! | 2 | the checkpoint entry, if one was written |
//! | 3 | the canonical state at the frontier |
//! | 4 | skeletons, in log order: list of records, below |
//! | 5 | sealed ids held by id only: their 32-byte ids one after another |
//! | 6 | the hash of the valid entries before the frontier |
//! | 7 | authors: list of identity ids |
//! | 8 | signing keys: list of key ids |
//! | 9 | cited heads: list of entry ids |
//! | 10 | epochs: list of epoch ids |
//!
//! A skeleton: `{1: entry id, 2: parents, 3: author, 4: key, 5: cited head,
//! 6: epoch, 7: time, 8: ops}`, where 3 to 6 are places in lists 7 to 10,
//! and a parent is the place of an earlier skeleton, or an entry id where
//! the parent is held whole. Most of a long history is a skeleton of a few
//! dozen bytes, and an id of 32 for its sealed form.

use std::collections::HashMap;

use cardinal_encoding::{Record, Value};
use cardinal_identity::EntryId;

use crate::entry::{SpaceEntry, SpaceId, SpaceOp};
use crate::space::LightParts;
use crate::Error;

/// Places of values in a list, first come first placed.
struct Table<const N: usize> {
    items: Vec<[u8; N]>,
    at: HashMap<[u8; N], u64>,
}

impl<const N: usize> Table<N> {
    fn new() -> Self {
        Table {
            items: Vec::new(),
            at: HashMap::new(),
        }
    }

    fn place(&mut self, x: [u8; N]) -> u64 {
        let next = self.items.len() as u64;
        *self.at.entry(x).or_insert_with(|| {
            self.items.push(x);
            next
        })
    }

    fn value(&self) -> Value {
        Value::list(self.items.iter().map(|x| Value::from(x.to_vec())))
    }
}

fn ids<const N: usize>(r: &Record, key: u64) -> Result<Vec<[u8; N]>, Error> {
    r.opt_list(key)?
        .unwrap_or(&[])
        .iter()
        .map(|v| {
            v.as_bytes()
                .and_then(|b| <[u8; N]>::try_from(b).ok())
                .ok_or(Error::Malformed("light holder's file"))
        })
        .collect()
}

impl LightParts {
    /// The parts in the base encoding.
    pub fn encode(&self) -> Vec<u8> {
        let (mut authors, mut keys, mut heads, mut epochs) =
            (Table::new(), Table::new(), Table::new(), Table::<16>::new());
        let mut place: HashMap<EntryId, u64> = HashMap::new();
        let mut skeletons = Vec::with_capacity(self.skeletons.len());
        for (i, e) in self.skeletons.iter().enumerate() {
            let parents = Value::list(e.parents().iter().map(|p| match place.get(p) {
                Some(n) => Value::from(*n),
                None => Value::from(p.to_vec()),
            }));
            let mut r = Record::new()
                .with(1, e.id())
                .with(2, parents)
                .with(3, authors.place(e.author()))
                .with(4, keys.place(e.signer()))
                .with(5, heads.place(e.author_head()))
                .with(6, epochs.place(e.epoch()))
                .with_opt(7, e.time());
            if !e.ops().is_empty() {
                r = r.with(8, Value::list(e.ops().iter().map(|o| o.record().clone())));
            }
            skeletons.push(Value::from(r));
            place.insert(e.id(), i as u64);
        }
        let by_id: Vec<u8> = self.by_id.iter().flatten().copied().collect();
        Record::new()
            .with(
                1,
                Value::list(self.frontier.iter().map(|x| Value::from(x.to_vec()))),
            )
            .with_opt(2, self.checkpoint)
            .with(3, self.state.clone())
            .with(4, Value::list(skeletons))
            .with(5, by_id)
            .with(6, self.valid_before)
            .with(7, authors.value())
            .with(8, keys.value())
            .with(9, heads.value())
            .with(10, epochs.value())
            .encode()
    }

    /// Reads back what [`encode`](Self::encode) wrote, for `space`.
    pub fn decode(bytes: &[u8], space: SpaceId) -> Result<LightParts, Error> {
        let bad = || Error::Malformed("light holder's file");
        let r = Record::decode(bytes).map_err(|_| bad())?;
        let authors = ids::<32>(&r, 7)?;
        let keys = ids::<32>(&r, 8)?;
        let heads = ids::<32>(&r, 9)?;
        let epochs = ids::<16>(&r, 10)?;
        let pick = |list: &[[u8; 32]], v: Option<u64>| -> Result<[u8; 32], Error> {
            list.get(v.ok_or_else(bad)? as usize)
                .copied()
                .ok_or_else(bad)
        };
        let mut skeletons: Vec<SpaceEntry> = Vec::new();
        for v in r.opt_list(4)?.unwrap_or(&[]) {
            let s = v.as_record().ok_or_else(bad)?;
            let mut parents = Vec::new();
            for p in s.list(2)? {
                parents.push(match p {
                    Value::Bytes(b) => <[u8; 32]>::try_from(b.as_slice()).map_err(|_| bad())?,
                    other => {
                        let n = other.as_uint().ok_or_else(bad)? as usize;
                        skeletons.get(n).ok_or_else(bad)?.id()
                    }
                });
            }
            let epoch = epochs.get(s.uint(6)? as usize).copied().ok_or_else(bad)?;
            let ops = s
                .opt_list(8)?
                .unwrap_or(&[])
                .iter()
                .map(|o| {
                    o.as_record()
                        .cloned()
                        .map(SpaceOp::from_record)
                        .ok_or_else(bad)
                })
                .collect::<Result<Vec<_>, _>>()?;
            skeletons.push(SpaceEntry::from_skeleton(
                s.bytes_n::<32>(1)?,
                pick(&keys, s.opt_uint(4)?)?,
                space,
                parents,
                pick(&authors, s.opt_uint(3)?)?,
                pick(&heads, s.opt_uint(5)?)?,
                ops,
                s.opt_uint(7)?,
                epoch,
            ));
        }
        let by_id_bytes = r.bytes(5)?;
        if by_id_bytes.len() % 32 != 0 {
            return Err(bad());
        }
        let by_id = by_id_bytes
            .chunks(32)
            .map(|c| <[u8; 32]>::try_from(c).expect("32"))
            .collect();
        Ok(LightParts {
            frontier: ids::<32>(&r, 1)?,
            checkpoint: r.opt_bytes_n::<32>(2)?,
            state: r
                .get(3)
                .and_then(|v| v.as_record())
                .cloned()
                .ok_or_else(bad)?,
            skeletons,
            by_id,
            valid_before: r.bytes_n::<32>(6)?,
        })
    }
}
