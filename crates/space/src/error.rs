//! Error type.

use std::fmt;

/// Why a space operation failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// The bytes are not a well-formed object.
    Encoding(cardinal_encoding::Error),
    /// A key or sealed record was rejected.
    Crypto(cardinal_crypto::Error),
    /// The entry's signature does not verify.
    BadSignature,
    /// The sealed entry exceeds 256 KiB.
    TooLarge,
    /// A field has the wrong shape.
    Malformed(&'static str),
    /// No key for the entry's epoch is held, and no wrap opened.
    NoEpochKey,
    /// The ciphertext did not decrypt under the epoch key.
    Decrypt,
    /// The sealed entry's nonce, epoch, or wraps do not match the inner
    /// entry (`spaces.md#entries-and-sealed-entries`).
    Mismatch(&'static str),
    /// The entry belongs to another space.
    WrongSpace,
    /// The author's identity log is not known.
    UnknownAuthor,
    /// The entry's signature cannot be checked yet: the author's identity
    /// log, as this device holds it, does not list the key its signature
    /// record names. It is not stored; it is taken when it comes again,
    /// once the log lists the key (`spaces.md#authors`, D207). Holds the
    /// author's identity id, whose log to get.
    KeyNotListed([u8; 32]),
    /// The operation is not allowed.
    NotAllowed(&'static str),
    /// From the identity crate.
    Identity(cardinal_identity::Error),
    /// The space's genesis names a base this software does not know, so it
    /// cannot check the space (`evolution.md#a-base-a-device-does-not-know`).
    UnknownBase([u8; 32]),
    /// The space's genesis names a space suite this software does not read,
    /// so it cannot check the space
    /// (`evolution.md#a-space-suite-a-device-does-not-know`, D136).
    UnknownSuite([u8; 32]),
}

impl Error {
    /// Whether a sealed entry that gives this fails a check a member makes,
    /// so that no later knowledge can make it one: it is dropped, and not
    /// fetched again (`spaces.md#entries-and-sealed-entries`, D346). What
    /// only cannot be checked or opened yet has not failed, nor has what is
    /// another space's.
    pub fn is_final(&self) -> bool {
        match self {
            Error::Encoding(_)
            | Error::Crypto(_)
            | Error::BadSignature
            | Error::TooLarge
            | Error::Malformed(_)
            | Error::Decrypt
            | Error::Mismatch(_) => true,
            Error::NoEpochKey
            | Error::WrongSpace
            | Error::UnknownAuthor
            | Error::KeyNotListed(_)
            | Error::NotAllowed(_)
            | Error::Identity(_)
            | Error::UnknownBase(_)
            | Error::UnknownSuite(_) => false,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Encoding(e) => write!(f, "encoding: {e}"),
            Error::Crypto(e) => write!(f, "crypto: {e}"),
            Error::BadSignature => f.write_str("bad signature"),
            Error::TooLarge => f.write_str("sealed entry exceeds 256 KiB"),
            Error::Malformed(why) => write!(f, "malformed entry: {why}"),
            Error::NoEpochKey => f.write_str("no key for this epoch"),
            Error::Decrypt => f.write_str("entry does not decrypt"),
            Error::Mismatch(why) => write!(f, "sealed entry does not match: {why}"),
            Error::WrongSpace => f.write_str("entry of another space"),
            Error::UnknownAuthor => f.write_str("unknown author"),
            Error::KeyNotListed(_) => f.write_str("its key is not listed in its author's log yet"),
            Error::NotAllowed(why) => write!(f, "not allowed: {why}"),
            Error::Identity(e) => write!(f, "identity: {e}"),
            Error::UnknownBase(_) | Error::UnknownSuite(_) => {
                f.write_str("it uses a format this app doesn't read")
            }
        }
    }
}

impl std::error::Error for Error {}

impl From<cardinal_encoding::Error> for Error {
    fn from(e: cardinal_encoding::Error) -> Error {
        Error::Encoding(e)
    }
}

impl From<cardinal_encoding::SchemaError> for Error {
    fn from(e: cardinal_encoding::SchemaError) -> Error {
        Error::Encoding(e.into())
    }
}

impl From<cardinal_encoding::DecodeError> for Error {
    fn from(e: cardinal_encoding::DecodeError) -> Error {
        Error::Encoding(e.into())
    }
}

impl From<cardinal_crypto::Error> for Error {
    fn from(e: cardinal_crypto::Error) -> Error {
        match e {
            cardinal_crypto::Error::Encoding(e) => Error::Encoding(e),
            cardinal_crypto::Error::Decrypt => Error::Decrypt,
            e => Error::Crypto(e),
        }
    }
}

impl From<cardinal_identity::Error> for Error {
    fn from(e: cardinal_identity::Error) -> Error {
        Error::Identity(e)
    }
}
