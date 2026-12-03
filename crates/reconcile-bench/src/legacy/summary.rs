//! Summaries, for links whose round trip is long (`sync.md#long-delays`).
//!
//! A summary gives every id the sender holds in a few bytes each: the
//! first `b`/8 bytes of `BLAKE3.keyed_hash(nonce, id)`, sorted. The
//! responder sends every object whose short id is absent from it, or, when
//! chance matches are likely enough to matter, every object it holds; and
//! then opens an ordinary reconciliation as its initiator, the exact
//! backstop.

use super::message::Message;
use cardinal_sync::{Id, Label, SetStore, SyncError};

/// Bytes of a summary message besides its short ids.
const SUMMARY_OVERHEAD: usize = 128;

/// How large a set a sender assumes the other may hold when it chooses the
/// length of its short ids: 2^32 ids.
pub const ASSUMED_OTHER_BITS: u32 = 32;

/// The short id of `id` under `nonce`: the first `width` bytes of
/// `BLAKE3.keyed_hash(nonce, id)`.
pub fn short_id(nonce: &[u8; 32], id: &Id, width: usize) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[..width].copy_from_slice(&blake3::keyed_hash(nonce, id).as_bytes()[..width]);
    out
}

/// The length of short ids, in bits, for a sender holding `n` ids: enough
/// that against a set of up to 2^[`ASSUMED_OTHER_BITS`] ids the expected
/// number of chance matches stays at most 2^-20, so the responder sends
/// only what is absent. A multiple of 8, from 8 to 256.
pub fn summary_bits(n: usize) -> u32 {
    let mine = usize::BITS - n.leading_zeros(); // n < 2^mine
    let want = mine + ASSUMED_OTHER_BITS + 20;
    want.div_ceil(8).clamp(1, 32) * 8
}

/// Whether a responder holding `n_mine` ids sends every one of them in
/// answer to a summary of `n_theirs` short ids of `bits` bits: whether
/// `E = n_mine × n_theirs / 2^bits` is more than 2^-20.
pub fn sends_everything(n_mine: u64, n_theirs: u64, bits: u32) -> bool {
    let p = u128::from(n_mine) * u128::from(n_theirs);
    if bits < 20 {
        return p > 0;
    }
    let shift = bits - 20;
    shift < 128 && p > (1u128 << shift)
}

/// A summary of every id `set` holds, as messages of at most `max_message`
/// bytes, the last marking the end of the turn. A set with no ids gives
/// one message with a count of 0: "I hold nothing".
pub fn summary_messages(
    label: Label,
    set: &impl SetStore,
    nonce: [u8; 32],
    bits: u32,
    max_message: usize,
) -> Vec<Message> {
    let width = (bits / 8) as usize;
    let n = set.len();
    let mut shorts: Vec<[u8; 32]> = Vec::with_capacity(n);
    let mut pos = 0;
    while pos < n {
        let end = n.min(pos + 4096);
        shorts.extend(
            set.ids(pos, end)
                .iter()
                .map(|id| short_id(&nonce, id, width)),
        );
        pos = end;
    }
    shorts.sort_unstable();
    let per = ((max_message.saturating_sub(SUMMARY_OVERHEAD)) / width).max(1);
    let mut out: Vec<Message> = shorts
        .chunks(per)
        .map(|c| Message::Summary {
            label,
            count: n as u64,
            nonce,
            bits,
            short_ids: c.iter().flat_map(|s| s[..width].iter().copied()).collect(),
            end: false,
        })
        .collect();
    if out.is_empty() {
        out.push(Message::Summary {
            label,
            count: 0,
            nonce,
            bits,
            short_ids: Vec::new(),
            end: false,
        });
    }
    if let Some(Message::Summary { end, .. }) = out.last_mut() {
        *end = true;
    }
    out
}

/// A whole summary, as received.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Summary {
    /// How many ids the sender holds.
    pub count: u64,
    /// The nonce of its short ids.
    pub nonce: [u8; 32],
    /// Their length in bits.
    pub bits: u32,
    /// The short ids, ascending, one after another.
    short_ids: Vec<u8>,
}

impl Summary {
    fn width(&self) -> usize {
        (self.bits / 8) as usize
    }

    /// Whether the sender gave `short` (a short id of this summary's
    /// width).
    fn holds(&self, short: &[u8]) -> bool {
        let w = self.width();
        let (mut lo, mut hi) = (0usize, self.short_ids.len() / w);
        while lo < hi {
            let mid = (lo + hi) / 2;
            match self.short_ids[mid * w..(mid + 1) * w].cmp(short) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => return true,
            }
        }
        false
    }

    /// Whether a responder holding `n_mine` ids sends them all
    /// ([`sends_everything`]).
    pub fn sends_everything(&self, n_mine: usize) -> bool {
        sends_everything(n_mine as u64, self.count, self.bits)
    }

    /// The answer of a responder whose ids are `set`: the ids of the
    /// objects to send, ascending. Every id it holds if
    /// [`sends_everything`](Summary::sends_everything), otherwise every id
    /// whose short id is absent from the summary.
    pub fn to_send(&self, set: &impl SetStore) -> Vec<Id> {
        let n = set.len();
        let everything = self.sends_everything(n);
        let w = self.width();
        let mut out = Vec::new();
        let mut pos = 0;
        while pos < n {
            let end = n.min(pos + 4096);
            for id in set.ids(pos, end) {
                if everything || !self.holds(&short_id(&self.nonce, &id, w)[..w]) {
                    out.push(id);
                }
            }
            pos = end;
        }
        out
    }
}

/// Reads a summary spread over messages, checking what spans them: fields
/// 1 to 4 repeated, short ids ascending across messages, and `count` of
/// them in all when the last message comes. Whatever breaks these is
/// malformed, and the stream it came on is to be reset.
pub struct SummaryReader {
    label: Label,
    limit: usize,
    head: Option<(u64, [u8; 32], u32)>,
    short_ids: Vec<u8>,
    done: bool,
}

impl SummaryReader {
    /// A reader of a summary of `label` that holds at most `limit` bytes of
    /// short ids, this device's bound on what a peer can make it hold.
    pub fn new(label: Label, limit: usize) -> SummaryReader {
        SummaryReader {
            label,
            limit,
            head: None,
            short_ids: Vec::new(),
            done: false,
        }
    }

    /// Takes one message of the summary. Returns the whole summary once its
    /// last message has come.
    pub fn push(&mut self, msg: &Message) -> Result<Option<Summary>, SyncError> {
        let Message::Summary {
            label,
            count,
            nonce,
            bits,
            short_ids,
            end,
        } = msg
        else {
            return Err(SyncError::Malformed("not a summary"));
        };
        if self.done {
            return Err(SyncError::Malformed("the summary has ended"));
        }
        if *label != self.label {
            return Err(SyncError::Malformed("message for another label"));
        }
        let head = (*count, *nonce, *bits);
        match self.head {
            None => self.head = Some(head),
            Some(h) if h != head => return Err(SyncError::Malformed("fields 1 to 4 must repeat")),
            Some(_) => {}
        }
        let w = (*bits / 8) as usize;
        if let (Some(last), Some(first)) = (
            self.short_ids
                .len()
                .checked_sub(w)
                .map(|i| &self.short_ids[i..]),
            short_ids.get(..w),
        ) {
            if last > first {
                return Err(SyncError::Malformed("short ids must ascend"));
            }
        }
        let total = (self.short_ids.len() + short_ids.len()) / w;
        if total as u64 > *count {
            return Err(SyncError::Malformed("more short ids than the count"));
        }
        if self.short_ids.len() + short_ids.len() > self.limit {
            return Err(SyncError::Malformed("larger than this device takes"));
        }
        self.short_ids.extend_from_slice(short_ids);
        if !*end {
            return Ok(None);
        }
        self.done = true;
        if total as u64 != *count {
            return Err(SyncError::Malformed("fewer short ids than the count"));
        }
        Ok(Some(Summary {
            count: *count,
            nonce: *nonce,
            bits: *bits,
            short_ids: std::mem::take(&mut self.short_ids),
        }))
    }
}
