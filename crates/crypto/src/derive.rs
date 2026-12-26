//! BLAKE3 hashing, keyed hashing, and the derivation function
//! (`crypto.md#derivations`).

use zeroize::Zeroizing;

/// Every `purpose` string the specification uses with [`derive`](fn@crate::derive)(fn@derive).
///
/// The context string is `"cardinal 2 " || purpose`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Purpose {
    /// `seal`: hybrid sealing key (crypto.md).
    Seal,
    /// `root key`: identity root key seed from the recovery phrase (identity.md).
    RootKey,
    /// `recovery key`: recovery seed from the recovery phrase (identity.md).
    RecoveryKey,
    /// `entry key`: space entry encryption key, from an epoch key (spaces.md).
    EntryKey,
    /// `epoch id`: epoch identifier, from an epoch key (spaces.md).
    EpochId,
    /// `convergence`: per-epoch convergence secret for chunks (blobs.md).
    Convergence,
    /// `reach node`: id of an identity's reach node, from its identity id (state.md).
    ReachNode,
    /// `mailbox`: envelope key, from an epoch key (hosts.md).
    Mailbox,
    /// `discovery`: LAN discovery MAC key (hosts.md).
    Discovery,
    /// `presence`: the key of a `c=` tag, from a presence secret
    /// (hosts.md#local-discovery, D74).
    Presence,
    /// `one-time`: the key of a Bluetooth tag from an invitation's
    /// one-time secret (carriers/ble.md).
    OneTime,
    /// `pairing channel`: the key of a Bluetooth tag from a pairing code's
    /// channel number alone, which anyone can make (carriers/ble.md).
    PairingChannel,
    /// `invite`: invitation keys (contact.md).
    Invite,
    /// `token`: link secret from a delivery token (link.md).
    Token,
    /// `pair`: pairing channel key (contact.md).
    Pair,
    /// `pair typer key`: the typer's key for the ML-KEM half of its link
    /// key, sent in pairing (contact.md, D169).
    PairTyperKey,
    /// `pair shower key`: the shower's, likewise.
    PairShowerKey,
    /// `handshake`: link handshake key schedule (link.md).
    Handshake,
    /// `rekey`: link post-quantum rekey (link.md).
    Rekey,
    /// `restore`: what a restore `prove` signs, after the mandatory rekey
    /// (hosts.md).
    Restore,
    /// `hybrid key`: hybrid key pair from a seed (crypto.md).
    HybridKey,
}

impl Purpose {
    /// All purposes, in the order of the specification's table.
    pub const ALL: [Purpose; 21] = [
        Purpose::Seal,
        Purpose::RootKey,
        Purpose::RecoveryKey,
        Purpose::EntryKey,
        Purpose::EpochId,
        Purpose::Convergence,
        Purpose::ReachNode,
        Purpose::Mailbox,
        Purpose::Discovery,
        Purpose::Presence,
        Purpose::OneTime,
        Purpose::PairingChannel,
        Purpose::Invite,
        Purpose::Token,
        Purpose::Pair,
        Purpose::PairTyperKey,
        Purpose::PairShowerKey,
        Purpose::Handshake,
        Purpose::Rekey,
        Purpose::Restore,
        Purpose::HybridKey,
    ];

    /// The purpose string from the specification's table.
    pub const fn as_str(self) -> &'static str {
        match self {
            Purpose::Seal => "seal",
            Purpose::RootKey => "root key",
            Purpose::RecoveryKey => "recovery key",
            Purpose::EntryKey => "entry key",
            Purpose::EpochId => "epoch id",
            Purpose::Convergence => "convergence",
            Purpose::ReachNode => "reach node",
            Purpose::Mailbox => "mailbox",
            Purpose::Discovery => "discovery",
            Purpose::Presence => "presence",
            Purpose::OneTime => "one-time",
            Purpose::PairingChannel => "pairing channel",
            Purpose::Invite => "invite",
            Purpose::Token => "token",
            Purpose::Pair => "pair",
            Purpose::PairTyperKey => "pair typer key",
            Purpose::PairShowerKey => "pair shower key",
            Purpose::Handshake => "handshake",
            Purpose::Rekey => "rekey",
            Purpose::Restore => "restore",
            Purpose::HybridKey => "hybrid key",
        }
    }

    /// The BLAKE3 key-derivation context: `"cardinal 2 " || purpose`.
    pub const fn context(self) -> &'static str {
        match self {
            Purpose::Seal => "cardinal 2 seal",
            Purpose::RootKey => "cardinal 2 root key",
            Purpose::RecoveryKey => "cardinal 2 recovery key",
            Purpose::EntryKey => "cardinal 2 entry key",
            Purpose::EpochId => "cardinal 2 epoch id",
            Purpose::Convergence => "cardinal 2 convergence",
            Purpose::ReachNode => "cardinal 2 reach node",
            Purpose::Mailbox => "cardinal 2 mailbox",
            Purpose::Discovery => "cardinal 2 discovery",
            Purpose::Presence => "cardinal 2 presence",
            Purpose::OneTime => "cardinal 2 one-time",
            Purpose::PairingChannel => "cardinal 2 pairing channel",
            Purpose::Invite => "cardinal 2 invite",
            Purpose::Token => "cardinal 2 token",
            Purpose::Pair => "cardinal 2 pair",
            Purpose::PairTyperKey => "cardinal 2 pair typer key",
            Purpose::PairShowerKey => "cardinal 2 pair shower key",
            Purpose::Handshake => "cardinal 2 handshake",
            Purpose::Rekey => "cardinal 2 rekey",
            Purpose::Restore => "cardinal 2 restore",
            Purpose::HybridKey => "cardinal 2 hybrid key",
        }
    }
}

/// `derive(purpose, material)`: 32 bytes of
/// `BLAKE3.derive_key("cardinal 2 " || purpose, material)`.
pub fn derive(purpose: Purpose, material: &[u8]) -> Zeroizing<[u8; 32]> {
    derive_parts(purpose, &[material])
}

/// [`derive`](fn@crate::derive)(fn@derive) over the concatenation of `parts`, without building it.
pub fn derive_parts(purpose: Purpose, parts: &[&[u8]]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    derive_into_parts(purpose, parts, &mut out[..]);
    out
}

/// Fills `out` with the extended output of `derive(purpose, material)`;
/// for derivations that need more than 32 bytes (the first 32 bytes equal
/// [`derive`](fn@crate::derive)(fn@derive)'s output).
pub fn derive_into(purpose: Purpose, material: &[u8], out: &mut [u8]) {
    derive_into_parts(purpose, &[material], out);
}

/// [`derive_into`] over the concatenation of `parts`.
pub fn derive_into_parts(purpose: Purpose, parts: &[&[u8]], out: &mut [u8]) {
    let mut h = blake3::Hasher::new_derive_key(purpose.context());
    for p in parts {
        h.update(p);
    }
    h.finalize_xof().fill(out);
}

/// `BLAKE3(data)`.
pub fn hash(data: &[u8]) -> [u8; 32] {
    *blake3::hash(data).as_bytes()
}

/// `BLAKE3` of the concatenation of `parts`.
pub fn hash_parts(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    for p in parts {
        h.update(p);
    }
    *h.finalize().as_bytes()
}

/// `BLAKE3.keyed_hash(key, data)`.
pub fn keyed_hash(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    keyed_hash_parts(key, &[data])
}

/// `BLAKE3.keyed_hash(key, ·)` of the concatenation of `parts`.
pub fn keyed_hash_parts(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
    let mut h = blake3::Hasher::new_keyed(key);
    for p in parts {
        h.update(p);
    }
    *h.finalize().as_bytes()
}

/// Compares two byte strings in constant time (for equal lengths).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contexts_match_strings() {
        for p in Purpose::ALL {
            assert_eq!(p.context(), format!("cardinal 2 {}", p.as_str()));
        }
    }

    #[test]
    fn derive_matches_blake3() {
        let out = derive(Purpose::Seal, b"material");
        assert_eq!(*out, blake3::derive_key("cardinal 2 seal", b"material"));
        let mut long = [0u8; 96];
        derive_into(Purpose::Seal, b"material", &mut long);
        assert_eq!(long[..32], out[..]);
        assert_eq!(*derive_parts(Purpose::Seal, &[b"mate", b"rial"]), *out);
    }

    #[test]
    fn hashes() {
        assert_eq!(hash(b"ab"), hash_parts(&[b"a", b"b"]));
        assert_eq!(
            keyed_hash(&[1; 32], b"ab"),
            keyed_hash_parts(&[1; 32], &[b"a", b"b"])
        );
        assert_eq!(
            keyed_hash(&[1; 32], b"ab"),
            *blake3::keyed_hash(&[1; 32], b"ab").as_bytes()
        );
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
    }
}
