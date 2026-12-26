//! Messages of the `sync` service (`sync.md#messages`).
//!
//! Each message is checked here on its own: its fields, their types, and
//! the rules one message can break by itself. What spans messages (a turn
//! going on where the one before stopped, a count that stays one value,
//! ids on the right side) is the exchange's ([`crate::exchange`]).

use cardinal_encoding::{Record, SchemaError, Value};

use crate::riblt::{self, Symbol};
use crate::{Id, Label, SyncError};

/// The most bytes a message of op 6 or 7 may take, and what an `objects`
/// message holds where its objects allow.
pub const MAX_MESSAGE: usize = 64 * 1024;

/// Ops 1 (the range drill-down) and 5 (the summary), retired by D113: a
/// device ignores them, as any op it does not know. One that sends them runs
/// software from before D113.
pub const RETIRED_OPS: [u64; 2] = [1, 5];

/// A stripe the opener names for the responder to push (`sync.md#push`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stripe {
    /// Which part, below `of` (field 7).
    pub index: u32,
    /// Of how many parts, 1 to 256 (field 8).
    pub of: u32,
    /// The most bytes of objects to push (field 9); `None`, the whole
    /// stripe.
    pub at_most: Option<u64>,
}

impl Stripe {
    /// Every id, with no cap.
    pub const ALL: Stripe = Stripe {
        index: 0,
        of: 1,
        at_most: None,
    };

    /// Whether `id` is in it.
    pub fn holds(&self, id: &Id) -> bool {
        riblt::in_stripe(id, self.index, self.of)
    }
}

/// What a turn's message carries: symbols or ids, never both.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Body {
    /// Fields 3 and 4: coded symbols from index `first`, packed.
    Symbols {
        /// The index of the first.
        first: u64,
        /// One or more symbols, written one after another.
        packed: Vec<u8>,
    },
    /// Field 5: ids the opener holds, ascending.
    Ids(Vec<Id>),
}

/// Op 6, symbols, which only the opener sends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Symbols {
    /// The set.
    pub label: Label,
    /// How many ids the opener's set holds.
    pub count: u64,
    /// Symbols or ids.
    pub body: Body,
    /// Whether it ends its turn (field 6).
    pub end: bool,
    /// Fields 7 to 9, in the first message only.
    pub stripe: Option<Stripe>,
}

/// What an answer says (op 7, field 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Status {
    /// 0: the difference is known; the ids are what the receiver lacks
    /// that the sender did not push.
    Decoded,
    /// 1: send this many more symbols.
    More(u64),
    /// 2: the ids are every id the responder holds.
    MyIds,
    /// 3: list every id you hold, instead of symbols.
    YourIds,
    /// 4: the ids are what the sender lacks: push their objects.
    PushMe,
}

impl Status {
    /// The status number.
    pub fn number(self) -> u64 {
        match self {
            Status::Decoded => 0,
            Status::More(_) => 1,
            Status::MyIds => 2,
            Status::YourIds => 3,
            Status::PushMe => 4,
        }
    }
}

/// Op 7, an answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    /// The set.
    pub label: Label,
    /// What it says.
    pub status: Status,
    /// Ids, by status, ascending.
    pub ids: Vec<Id>,
    /// Whether it is the last message of its answer (field 5).
    pub last: bool,
}

/// A message of the `sync` service.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    /// 2: `{0: 2, 1: label, 2: ids}`; at most [`MAX_WANT`](crate::MAX_WANT) ids.
    Want {
        /// The set.
        label: Label,
        /// Ids requested.
        ids: Vec<Id>,
    },
    /// 3: `{0: 3, 1: label, 2: list of object bytes}`.
    Objects {
        /// The set.
        label: Label,
        /// Each object's bytes, as stored.
        objects: Vec<Vec<u8>>,
    },
    /// 4: `{0: 4, 1: label, 2: ids}`; at most 256 ids.
    Heads {
        /// The set.
        label: Label,
        /// The latest objects the sender holds.
        ids: Vec<Id>,
    },
    /// 6: symbols, or the opener's ids.
    Symbols(Symbols),
    /// 7: an answer.
    Answer(Answer),
}

fn id_list(ids: &[Id]) -> Value {
    Value::List(ids.iter().map(|id| Value::from(*id)).collect())
}

fn read_ids(r: &Record, key: u64) -> Result<Vec<Id>, SyncError> {
    r.list(key)?
        .iter()
        .map(|v| {
            v.as_bytes()
                .and_then(|b| <[u8; 32]>::try_from(b).ok())
                .ok_or(SyncError::Schema(SchemaError::Invalid(
                    "ids must be 32 bytes",
                )))
        })
        .collect()
}

/// The ids of a `want` or `heads`: at most [`MAX_WANT`](crate::MAX_WANT),
/// more being malformed, not cut short (D168).
fn read_most(r: &Record, key: u64) -> Result<Vec<Id>, SyncError> {
    let ids = read_ids(r, key)?;
    if ids.len() > crate::MAX_WANT {
        return Err(SyncError::Malformed("more than 256 ids"));
    }
    Ok(ids)
}

/// Ids of an exchange: 32 bytes and strictly ascending.
fn read_ascending(r: &Record, key: u64) -> Result<Vec<Id>, SyncError> {
    let ids = read_ids(r, key).map_err(|_| SyncError::Malformed("ids that are not 32 bytes"))?;
    if ids.windows(2).any(|w| w[0] >= w[1]) {
        return Err(SyncError::Malformed("ids that are not ascending"));
    }
    Ok(ids)
}

/// A field that is `true` or left out.
fn read_true(r: &Record, key: u64) -> Result<bool, SyncError> {
    match r.get(key) {
        None => Ok(false),
        Some(v) if v.as_uint() == Some(1) => Ok(true),
        Some(_) => Err(SyncError::Malformed("a mark that is not true")),
    }
}

fn malformed(e: SchemaError) -> SyncError {
    let _ = e;
    SyncError::Malformed("a field of the wrong type")
}

impl Message {
    /// The record form.
    pub fn to_record(&self) -> Record {
        match self {
            Message::Want { label, ids } => Record::new()
                .with(0, 2u64)
                .with(1, *label)
                .with(2, id_list(ids)),
            Message::Objects { label, objects } => {
                Record::new().with(0, 3u64).with(1, *label).with(
                    2,
                    Value::List(objects.iter().map(|o| Value::from(o.clone())).collect()),
                )
            }
            Message::Heads { label, ids } => Record::new()
                .with(0, 4u64)
                .with(1, *label)
                .with(2, id_list(ids)),
            Message::Symbols(s) => {
                let mut r = Record::new()
                    .with(0, 6u64)
                    .with(1, s.label)
                    .with(2, s.count);
                match &s.body {
                    Body::Symbols { first, packed } => {
                        r = r.with(3, *first).with(4, packed.clone());
                    }
                    Body::Ids(ids) => r = r.with(5, id_list(ids)),
                }
                r.with_opt(6, s.end.then_some(1u64))
                    .with_opt(7, s.stripe.map(|t| u64::from(t.index)))
                    .with_opt(8, s.stripe.map(|t| u64::from(t.of)))
                    .with_opt(9, s.stripe.and_then(|t| t.at_most))
            }
            Message::Answer(a) => Record::new()
                .with(0, 7u64)
                .with(1, a.label)
                .with(2, a.status.number())
                .with_opt(
                    3,
                    match a.status {
                        Status::More(n) => Some(n),
                        _ => None,
                    },
                )
                .with_opt(4, (!a.ids.is_empty()).then(|| id_list(&a.ids)))
                .with_opt(5, a.last.then_some(1u64)),
        }
    }

    /// Reads the record form, checking what one message can break by
    /// itself. A message of op 6 or 7 that breaks a rule is
    /// [`SyncError::Malformed`]; an op this implementation does not know,
    /// the retired 1 and 5 among them, is [`SyncError::UnknownOp`], which a
    /// device ignores.
    pub fn from_record(r: &Record) -> Result<Message, SyncError> {
        let op = r.uint(0)?;
        if matches!(op, 6 | 7) {
            return Message::exchange_from_record(op, r);
        }
        let label = r.bytes_n::<32>(1)?;
        Ok(match op {
            2 => Message::Want {
                label,
                ids: read_most(r, 2)?,
            },
            3 => Message::Objects {
                label,
                objects: r
                    .list(2)?
                    .iter()
                    .map(|v| {
                        v.as_bytes()
                            .map(<[u8]>::to_vec)
                            .ok_or(SchemaError::Invalid("objects must be bytes"))
                    })
                    .collect::<Result<_, _>>()?,
            },
            4 => Message::Heads {
                label,
                ids: read_most(r, 2)?,
            },
            _ => return Err(SyncError::UnknownOp(op)),
        })
    }

    fn exchange_from_record(op: u64, r: &Record) -> Result<Message, SyncError> {
        if r.encoded_len() > MAX_MESSAGE {
            return Err(SyncError::Malformed("a message over 64 KiB"));
        }
        let label = r.bytes_n::<32>(1).map_err(malformed)?;
        if op == 6 {
            let count = r.uint(2).map_err(malformed)?;
            let body = match (r.get(4), r.get(5)) {
                (Some(_), None) => {
                    let packed = r.bytes(4).map_err(malformed)?.to_vec();
                    if packed.is_empty() {
                        return Err(SyncError::Malformed("no symbols"));
                    }
                    riblt::unpack(&packed)?;
                    let first = r
                        .opt_uint(3)
                        .map_err(malformed)?
                        .ok_or(SyncError::Malformed("symbols with no first index"))?;
                    Body::Symbols { first, packed }
                }
                (None, Some(_)) => {
                    if r.contains(3) {
                        return Err(SyncError::Malformed("a first index with no symbols"));
                    }
                    Body::Ids(read_ascending(r, 5)?)
                }
                (Some(_), Some(_)) => {
                    return Err(SyncError::Malformed("both symbols and ids"));
                }
                (None, None) => return Err(SyncError::Malformed("neither symbols nor ids")),
            };
            let stripe = match (
                r.opt_uint(7).map_err(malformed)?,
                r.opt_uint(8).map_err(malformed)?,
            ) {
                (Some(i), Some(k)) if (1..=256).contains(&k) && i < k => {
                    let at_most = r.opt_uint(9).map_err(malformed)?;
                    if at_most == Some(0) {
                        return Err(SyncError::Malformed("push at most nothing"));
                    }
                    Some(Stripe {
                        index: i as u32,
                        of: k as u32,
                        at_most,
                    })
                }
                (None, None) => {
                    if r.contains(9) {
                        return Err(SyncError::Malformed("push at most with no stripe"));
                    }
                    None
                }
                _ => return Err(SyncError::Malformed("a stripe out of range")),
            };
            return Ok(Message::Symbols(Symbols {
                label,
                count,
                body,
                end: read_true(r, 6)?,
                stripe,
            }));
        }
        let status = match r.uint(2).map_err(malformed)? {
            0 => Status::Decoded,
            1 => {
                let n = r
                    .opt_uint(3)
                    .map_err(malformed)?
                    .ok_or(SyncError::Malformed("more with no number"))?;
                if n == 0 {
                    return Err(SyncError::Malformed("more for no symbols"));
                }
                Status::More(n)
            }
            2 => Status::MyIds,
            3 => Status::YourIds,
            4 => Status::PushMe,
            _ => return Err(SyncError::Malformed("an unknown status")),
        };
        if !matches!(status, Status::More(_)) && r.contains(3) {
            return Err(SyncError::Malformed("more with another status"));
        }
        let ids = match r.get(4) {
            None => Vec::new(),
            Some(_) => {
                if !matches!(status, Status::Decoded | Status::MyIds | Status::PushMe) {
                    return Err(SyncError::Malformed("ids with a status that has none"));
                }
                let ids = read_ascending(r, 4)?;
                if ids.is_empty() {
                    return Err(SyncError::Malformed("an empty list of ids"));
                }
                ids
            }
        };
        if status == Status::PushMe && ids.is_empty() {
            return Err(SyncError::Malformed("a push me that names nothing"));
        }
        let last = read_true(r, 5)?;
        if matches!(status, Status::More(_) | Status::YourIds) && !last {
            return Err(SyncError::Malformed(
                "an answer of one message not marked last",
            ));
        }
        Ok(Message::Answer(Answer {
            label,
            status,
            ids,
            last,
        }))
    }

    /// The canonical encoding.
    pub fn encode(&self) -> Vec<u8> {
        self.to_record().encode()
    }

    /// Decodes a message.
    pub fn decode(bytes: &[u8]) -> Result<Message, SyncError> {
        Message::from_record(&Record::decode(bytes)?)
    }

    /// The label (or, for heads, the space id) the message is about.
    pub fn label(&self) -> &Label {
        match self {
            Message::Want { label, .. }
            | Message::Objects { label, .. }
            | Message::Heads { label, .. } => label,
            Message::Symbols(s) => &s.label,
            Message::Answer(a) => &a.label,
        }
    }
}

/// The symbols of a message of op 6, unpacked (checked when it was read).
pub fn symbols_of(packed: &[u8]) -> Vec<Symbol> {
    riblt::unpack(packed).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sym(m: &Message) -> Result<Message, SyncError> {
        Message::decode(&m.encode())
    }

    /// D168 #2 (`sync.md#fetching-objects`, `#notices`): a `want` or
    /// `heads` naming more than 256 ids is malformed, not cut short.
    #[test]
    fn a_want_or_heads_of_more_than_256_ids_is_malformed() {
        let label = [7; 32];
        for n in [256usize, 257] {
            let ids: Vec<Id> = (0..n).map(|i| [(i % 251) as u8; 32]).collect();
            for m in [
                Message::Want {
                    label,
                    ids: ids.clone(),
                },
                Message::Heads {
                    label,
                    ids: ids.clone(),
                },
            ] {
                let read = Message::decode(&m.encode());
                if n <= 256 {
                    assert_eq!(read.unwrap(), m);
                } else {
                    assert!(
                        matches!(read, Err(SyncError::Malformed(_))),
                        "{n}: {read:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn round_trips() {
        let packed = riblt::pack(&[Symbol {
            sum: [3; 32],
            check: 9,
            count: 2,
        }]);
        let msgs = vec![
            Message::Want {
                label: [1; 32],
                ids: vec![[5; 32]],
            },
            Message::Objects {
                label: [1; 32],
                objects: vec![b"abc".to_vec(), vec![]],
            },
            Message::Heads {
                label: [7; 32],
                ids: vec![[8; 32], [9; 32]],
            },
            Message::Symbols(Symbols {
                label: [1; 32],
                count: 2,
                body: Body::Symbols {
                    first: 0,
                    packed: packed.clone(),
                },
                end: true,
                stripe: Some(Stripe {
                    index: 1,
                    of: 3,
                    at_most: Some(4096),
                }),
            }),
            Message::Symbols(Symbols {
                label: [1; 32],
                count: 0,
                body: Body::Ids(vec![]),
                end: true,
                stripe: Some(Stripe::ALL),
            }),
            Message::Answer(Answer {
                label: [1; 32],
                status: Status::More(7),
                ids: vec![],
                last: true,
            }),
            Message::Answer(Answer {
                label: [1; 32],
                status: Status::PushMe,
                ids: vec![[1; 32], [2; 32]],
                last: false,
            }),
            Message::Answer(Answer {
                label: [1; 32],
                status: Status::Decoded,
                ids: vec![],
                last: true,
            }),
        ];
        for m in msgs {
            assert_eq!(sym(&m).unwrap(), m);
        }
    }

    #[test]
    fn retired_and_unknown_ops_are_unknown() {
        for op in [1u64, 5, 8, 99] {
            let r = Record::new().with(0, op).with(1, [0u8; 32]);
            assert_eq!(
                Message::from_record(&r),
                Err(SyncError::UnknownOp(op)),
                "op {op}"
            );
        }
    }

    #[test]
    fn what_one_message_can_break() {
        let base = || Record::new().with(0, 6u64).with(1, [0u8; 32]).with(2, 1u64);
        let packed = riblt::pack(&[Symbol {
            sum: [3; 32],
            check: 9,
            count: 1,
        }]);
        let bad = |r: Record| matches!(Message::from_record(&r), Err(SyncError::Malformed(_)));
        assert!(!bad(base().with(3, 0u64).with(4, packed.clone())));
        assert!(bad(base().with(4, packed.clone())), "no first");
        assert!(
            bad(base().with(3, 0u64).with(4, packed[..40].to_vec())),
            "not whole"
        );
        assert!(
            bad(base().with(3, 0u64).with(4, Vec::<u8>::new())),
            "no symbols"
        );
        assert!(bad(base()
            .with(3, 0u64)
            .with(4, packed.clone())
            .with(5, id_list(&[[1; 32]]))));
        assert!(bad(base()), "neither");
        assert!(
            bad(base().with(5, id_list(&[[2; 32], [1; 32]]))),
            "descending"
        );
        assert!(
            bad(base().with(5, id_list(&[[1; 32], [1; 32]]))),
            "repeated"
        );
        assert!(bad(
            base().with(5, Value::List(vec![Value::from(vec![1u8; 31])]))
        ));
        assert!(bad(base().with(5, id_list(&[[1; 32]])).with(3, 0u64)));
        assert!(
            bad(base().with(5, id_list(&[[1; 32]])).with(6, 0u64)),
            "end false"
        );
        let ids = || base().with(5, id_list(&[[1; 32]]));
        assert!(!bad(ids().with(7, 0u64).with(8, 1u64)));
        assert!(!bad(ids().with(7, 255u64).with(8, 256u64).with(9, 1u64)));
        assert!(bad(ids().with(7, 1u64).with(8, 1u64)), "out of range");
        assert!(bad(ids().with(7, 0u64).with(8, 257u64)));
        assert!(bad(ids().with(7, 0u64).with(8, 0u64)));
        assert!(bad(ids().with(7, 0u64)), "half a stripe");
        assert!(bad(ids().with(9, 10u64)), "a cap with no stripe");
        assert!(bad(ids().with(7, 0u64).with(8, 1u64).with(9, 0u64)));

        let ans = |status: u64| {
            Record::new()
                .with(0, 7u64)
                .with(1, [0u8; 32])
                .with(2, status)
        };
        assert!(!bad(ans(1).with(3, 5u64).with(5, 1u64)));
        assert!(bad(ans(1).with(5, 1u64)), "more with no number");
        assert!(bad(ans(1).with(3, 0u64).with(5, 1u64)));
        assert!(bad(ans(1).with(3, 5u64)), "one message, not last");
        assert!(bad(ans(3)), "your ids not last");
        assert!(bad(ans(0).with(3, 5u64)));
        assert!(bad(ans(5).with(5, 1u64)), "unknown status");
        assert!(bad(ans(4).with(5, 1u64)), "push me naming nothing");
        assert!(bad(ans(1)
            .with(3, 1u64)
            .with(4, id_list(&[[1; 32]]))
            .with(5, 1u64)));
        assert!(bad(ans(0).with(4, Value::List(vec![])).with(5, 1u64)));
        assert!(!bad(ans(0).with(5, 1u64)));
        assert!(!bad(ans(2)));
        // Over 64 KiB.
        let many: Vec<Id> = (0..2100u32)
            .map(|i| {
                let mut id = [0u8; 32];
                id[..4].copy_from_slice(&i.to_be_bytes());
                id
            })
            .collect();
        assert!(bad(ans(0).with(4, id_list(&many))));
    }
}
