//! Sync (`core/spec/sync.md`): rateless reconciliation of sets of 32-byte
//! ids, with push ([`exchange`], over the coded symbols of [`riblt`]),
//! fetching objects with `want` and `objects`, `heads` notices, the `blob`
//! service's messages, and bundles for sneakernet.
//!
//! Everything here is transport-agnostic. An [`exchange::Opener`] and an
//! [`exchange::Responder`] are state machines: feed each the other's
//! messages, and each says what to send, what it lacks, and what it is asked
//! to push. Ids learned to be lacking are fetched with [`want_messages`],
//! spread across peers with a [`Spread`].
//!
//! Ops 1 (the range drill-down) and 5 (the summary) are retired (D113):
//! they decode as [`SyncError::UnknownOp`], which a device ignores.

mod blob;
mod bundle;
mod error;
pub mod exchange;
mod fetch;
mod message;
pub mod riblt;
mod set;
mod spread;

pub use blob::{BlobItem, BlobReply, BlobRequest, MAX_BLOB_REQUEST};
pub use bundle::Bundle;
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
