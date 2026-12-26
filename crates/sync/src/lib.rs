//! Sync (`core/spec/sync.md`): rateless reconciliation of sets of 32-byte
//! ids, with push ([`exchange`], over the coded symbols of [`riblt`]),
//! fetching objects with `want` and `objects`, `heads` notices, the `blob`
//! service's messages. Bundles are cut (D124): core kind 12 is retired.
//!
//! Everything here is transport-agnostic. An [`exchange::Opener`] and an
//! [`exchange::Responder`] are state machines: feed each the other's
//! messages, and each says what to send, what it lacks, and what it is asked
//! to push. Ids learned to be lacking are fetched with [`want_messages`],
//! spread across peers with a [`Spread`].
//!
//! Ops 1 (the range drill-down) and 5 (the summary) are retired (D113):
//! they decode as [`SyncError::UnknownOp`], which a device ignores.

mod ask;
mod blob;
mod error;
pub mod exchange;
mod fetch;
mod message;
pub mod riblt;
mod set;
mod spread;

pub use ask::{proof, BlobAsk, HeldReply, ProofItem, ProveReply, Standing};
pub use blob::{BlobItem, BlobReply, BlobRequest, MAX_BLOB_REQUEST, MAX_CIPHERTEXT};
pub use error::SyncError;
pub use fetch::{answer_want, objects_messages, want_messages, MAX_WANT};
pub use message::{
    symbols_of, Answer, Body, Message, Status, Stripe, Symbols, MAX_MESSAGE, RETIRED_OPS,
};
pub use set::{EmptySet, MemSet, SetStore};
pub use spread::Spread;

/// A 32-byte object id, ordered bytewise.
pub type Id = [u8; 32];

/// A 32-byte set label.
pub type Label = [u8; 32];

/// The label of an identity log's set: `BLAKE3("identity log" || identity id)`.
pub fn identity_log_label(identity: &Id) -> Label {
    let mut h = blake3::Hasher::new();
    h.update(b"identity log");
    h.update(identity);
    *h.finalize().as_bytes()
}

/// The label of the one set of all the pieces a host stores for a person:
/// `BLAKE3("stored pieces" || identity id)` (`hosts.md#storage`).
pub fn stored_pieces_label(identity: &Id) -> Label {
    let mut h = blake3::Hasher::new();
    h.update(b"stored pieces");
    h.update(identity);
    *h.finalize().as_bytes()
}
