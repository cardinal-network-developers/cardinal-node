//! What the link needs from the identity layer, as traits, plus a small
//! in-memory implementation for tests and simple deployments.
//!
//! The daemon implements [`PeerDirectory`] over the identity logs and space
//! memberships it holds, so this crate does not depend on the identity
//! crate.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};

use cardinal_crypto::{HybridPublicKey, KemPublicKey};

/// The identity layer as the link sees it.
pub trait PeerDirectory: Send + Sync + 'static {
    /// The full link key of the device with this X25519 static key, if this
    /// device accepts sessions from it without a secret: its own devices,
    /// devices of identities it has a relationship or a space with, and its
    /// hosts (`link.md#keys`). `None` means "a stranger".
    fn link_key(&self, static_x25519: &[u8; 32]) -> Option<HybridPublicKey>;

    /// The link key to encapsulate to in answering an initiation from this
    /// static key, asked once for each. Nothing shows who holds the X25519
    /// half a log lists, so two logs may list one beside different ML-KEM
    /// halves, and only the true one makes a session. A directory that
    /// cannot tell them apart gives a different one each time.
    fn link_key_to_answer(&self, static_x25519: &[u8; 32]) -> Option<HybridPublicKey> {
        self.link_key(static_x25519)
    }

    /// Whether the key whose fingerprint is `key` is effective in the log
    /// of `identity`, and that log lists as its link key the whole hybrid
    /// key the session used: `static_x25519` as the X25519 half, and, where
    /// the handshake encapsulated to an ML-KEM key of the peer, `kem` as
    /// the ML-KEM half (`link.md#identity-binding`, D191). Where it
    /// encapsulated to none (an invitation, the restore case), `kem` is
    /// `None` and the claim rests on X25519.
    fn verify_device(
        &self,
        identity: &[u8; 32],
        key: &[u8; 32],
        static_x25519: &[u8; 32],
        kem: Option<&KemPublicKey>,
    ) -> bool;

    /// The full link key of a device with this X25519 static key that a
    /// log this device holds once listed and has since removed, its own
    /// person's or a contact's: such a device is let finish the handshake
    /// and make its claim, so that it can be sent the removal before the
    /// session closes (`link.md#identity-binding`, D287). `None` for any
    /// other.
    fn removed_link_key(&self, static_x25519: &[u8; 32]) -> Option<HybridPublicKey> {
        let _ = static_x25519;
        None
    }

    /// Whether the key whose fingerprint is `key` was in the log of
    /// `identity`, as this device holds it, with the whole hybrid key the
    /// session used as its link key (as [`PeerDirectory::verify_device`]
    /// checks), and that log has removed it (D287).
    fn removed_device(
        &self,
        identity: &[u8; 32],
        key: &[u8; 32],
        static_x25519: &[u8; 32],
        kem: Option<&KemPublicKey>,
    ) -> bool {
        let _ = (identity, key, static_x25519, kem);
        false
    }
}

/// This device's identity, for its `device claim` frames.
#[derive(Clone)]
pub struct LocalIdentity {
    /// Identity id.
    pub identity: [u8; 32],
    /// The fingerprint of this device's key.
    pub signing_key: [u8; 32],
}

impl std::fmt::Debug for LocalIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalIdentity")
            .field("identity", &hex8(&self.identity))
            .finish_non_exhaustive()
    }
}

/// What a session knows about the peer's identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerIdentity {
    /// Identity id from the peer's device claim.
    pub identity: [u8; 32],
    /// The fingerprint of the peer's device key.
    pub signing_key: [u8; 32],
    /// `true` if [`PeerDirectory::verify_device`] confirmed the proof
    /// against the identity log. `false` if it was accepted provisionally
    /// in a session opened with a secret, because it matched what the
    /// secret's issuer expected (an invitation or a pairing); the daemon
    /// must re-check once it has the log
    /// ([`Endpoint::recheck_peers`](crate::Endpoint::recheck_peers)).
    pub verified_by_log: bool,
}

/// Who may complete a session opened with a secret, for sessions whose
/// peer's identity log is not known yet.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExpectedPeer {
    /// If set, the peer's device proof must name this identity (an
    /// invitation's `for` field, or the inviter identity on the invitee's
    /// side).
    pub identity: Option<[u8; 32]>,
    /// If set, the peer's device claim must name this key, by fingerprint
    /// (pairing).
    pub signing_key: Option<[u8; 32]>,
    /// If set, the peer must present no identity (an empty device proof).
    pub no_identity: bool,
}

/// A simple [`PeerDirectory`] held in memory.
#[derive(Default)]
pub struct MemoryDirectory {
    inner: RwLock<MemInner>,
}

#[derive(Default)]
struct MemInner {
    peers: HashMap<[u8; 32], HybridPublicKey>,
    devices: HashSet<([u8; 32], [u8; 32], [u8; 32])>,
}

impl MemoryDirectory {
    /// An empty directory.
    pub fn new() -> Arc<MemoryDirectory> {
        Arc::new(MemoryDirectory::default())
    }

    /// Accepts sessions from this link key.
    pub fn add_peer(&self, link_key: HybridPublicKey) {
        self.inner
            .write()
            .expect("lock")
            .peers
            .insert(*link_key.x25519(), link_key);
    }

    /// Records a device of an identity (and accepts its link key).
    pub fn add_device(&self, identity: [u8; 32], signing_key: [u8; 32], link_key: HybridPublicKey) {
        let mut g = self.inner.write().expect("lock");
        g.devices
            .insert((identity, signing_key, *link_key.x25519()));
        g.peers.insert(*link_key.x25519(), link_key);
    }

    /// Forgets a device (as if removed from its log).
    pub fn remove_device(
        &self,
        identity: &[u8; 32],
        signing_key: &[u8; 32],
        static_x25519: &[u8; 32],
    ) {
        let mut g = self.inner.write().expect("lock");
        g.devices.remove(&(*identity, *signing_key, *static_x25519));
        g.peers.remove(static_x25519);
    }
}

impl PeerDirectory for MemoryDirectory {
    fn link_key(&self, static_x25519: &[u8; 32]) -> Option<HybridPublicKey> {
        self.inner
            .read()
            .expect("lock")
            .peers
            .get(static_x25519)
            .cloned()
    }

    fn verify_device(
        &self,
        identity: &[u8; 32],
        key: &[u8; 32],
        static_x25519: &[u8; 32],
        kem: Option<&KemPublicKey>,
    ) -> bool {
        let g = self.inner.read().expect("lock");
        g.devices.contains(&(*identity, *key, *static_x25519))
            && kem.is_none_or(|k| g.peers.get(static_x25519).is_some_and(|l| l.kem() == k))
    }
}

pub(crate) fn hex8(b: &[u8]) -> String {
    b.iter().take(8).map(|x| format!("{x:02x}")).collect()
}
