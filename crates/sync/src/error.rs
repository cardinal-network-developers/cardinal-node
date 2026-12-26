//! Error type.

use std::fmt;

/// Why a sync message was rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SyncError {
    /// The bytes are not one canonical value.
    Decode(cardinal_encoding::DecodeError),
    /// The value does not match the message's schema.
    Schema(cardinal_encoding::SchemaError),
    /// A message op this implementation does not know, a retired one
    /// included: ignored (`sync.md#messages`).
    UnknownOp(u64),
    /// A message of an exchange that breaks a rule of
    /// `sync.md#malformed-exchanges`: its stream is reset.
    Malformed(&'static str),
}

impl fmt::Display for SyncError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SyncError::Decode(e) => write!(f, "sync message: {e}"),
            SyncError::Schema(e) => write!(f, "sync message: {e}"),
            SyncError::UnknownOp(op) => write!(f, "unknown sync op {op}"),
            SyncError::Malformed(why) => write!(f, "malformed exchange: {why}"),
        }
    }
}

impl std::error::Error for SyncError {}

impl From<cardinal_encoding::DecodeError> for SyncError {
    fn from(e: cardinal_encoding::DecodeError) -> SyncError {
        SyncError::Decode(e)
    }
}

impl From<cardinal_encoding::SchemaError> for SyncError {
    fn from(e: cardinal_encoding::SchemaError) -> SyncError {
        SyncError::Schema(e)
    }
}

impl From<cardinal_encoding::Error> for SyncError {
    fn from(e: cardinal_encoding::Error) -> SyncError {
        match e {
            cardinal_encoding::Error::Decode(d) => SyncError::Decode(d),
            cardinal_encoding::Error::Schema(s) => SyncError::Schema(s),
        }
    }
}
