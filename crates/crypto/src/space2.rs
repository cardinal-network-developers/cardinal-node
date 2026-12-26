//! Space suite 2's signatures (`suites/space-2.md`): ML-DSA-44 in its pure
//! form, hedged, verified before release, its weak keys refused, as the
//! identity suite's device keys are; a key named by `BLAKE3` of its 1,312
//! bytes; and the contexts it signs under.
//!
//! The suite's call keys are Ed25519 ([`crate::SigningKey`]), signed for by
//! a call key statement under [`CALL_KEY_CONTEXT`].

use crate::suite::{Algorithm, DeviceKey, ML_DSA_44_PUBLIC_LEN, ML_DSA_44_SIGNATURE_LEN};
use crate::Error;

/// A space entry, over its id (`suites/space-2.md#what-is-signed`).
pub const ENTRY_CONTEXT: &[u8] = b"cardinal space 2 entry";
/// A call key statement, over `space id || call id || varint(sequence) ||
/// call key`.
pub const CALL_KEY_CONTEXT: &[u8] = b"cardinal space 2 call key";
/// A group call's frame, signed by a call key (`calls.md#call-keys`):
/// Ed25519 over this text and what the frame covers.
pub const CALL_FRAME_CONTEXT: &[u8] = b"cardinal space 2 call frame";
/// A picture, a viewport and a camera word in a group call of such a
/// space (`basics/video.md#groups`, D202).
pub const CALL_PICTURE_CONTEXT: &[u8] = b"cardinal space 2 call picture";
/// See [`CALL_PICTURE_CONTEXT`].
pub const CALL_VIEWPORT_CONTEXT: &[u8] = b"cardinal space 2 call viewport";
/// See [`CALL_PICTURE_CONTEXT`].
pub const CALL_CAMERA_CONTEXT: &[u8] = b"cardinal space 2 call camera";

/// Length of a space key of the suite.
pub const PUBLIC_LEN: usize = ML_DSA_44_PUBLIC_LEN;
/// Length of a signature of the suite.
pub const SIGNATURE_LEN: usize = ML_DSA_44_SIGNATURE_LEN;

/// A space key's name, its fingerprint: `BLAKE3` of its 1,312 bytes, no
/// algorithm id (`suites/space-2.md#how-a-key-is-named`).
pub fn fingerprint(public: &[u8]) -> [u8; 32] {
    *blake3::hash(public).as_bytes()
}

/// Whether the suite refuses `public` as a space key: of another length
/// than 1,312 bytes, or weak (`suites/space-2.md#add_space_key`).
pub fn refuses(public: &[u8]) -> bool {
    Algorithm::MlDsa44.is_weak(public)
}

/// `ML-DSA.Verify` of `msg` under `ctx` by `public`, refusing a key of
/// another length, a weak key, and a signature of another length
/// (`suites/space-2.md#what-a-verifier-accepts`, points 1, 3 and 4).
pub fn verify(public: &[u8], ctx: &[u8], msg: &[u8], signature: &[u8]) -> Result<(), Error> {
    Algorithm::MlDsa44.verify(public, ctx, msg, signature)
}

/// A device's space key of the suite: an ML-DSA-44 key, which signs
/// hedged and verifies what it made before it gives it back
/// ([`DeviceKey::sign`]).
pub struct SpaceKey(DeviceKey);

impl SpaceKey {
    /// The key whose seed `ξ` is `seed`.
    pub fn from_seed(seed: &[u8; 32]) -> SpaceKey {
        SpaceKey(DeviceKey::from_seed(seed))
    }

    /// The whole key, 1,312 bytes.
    pub fn public_key(&self) -> &[u8] {
        self.0.public_key()
    }

    /// Its name: [`fingerprint`] of the whole key.
    pub fn fingerprint(&self) -> [u8; 32] {
        fingerprint(self.0.public_key())
    }

    /// Signs `msg` under `ctx`, hedged, verified before release.
    pub fn sign(&self, ctx: &[u8], msg: &[u8]) -> Result<Vec<u8>, Error> {
        self.0.sign(ctx, msg)
    }

    /// [`sign`](Self::sign) with a given `rnd`: for test vectors.
    #[cfg(any(test, feature = "test-rng"))]
    pub fn sign_fixed(&self, ctx: &[u8], msg: &[u8], rnd: &[u8; 32]) -> Result<Vec<u8>, Error> {
        self.0.sign_fixed(ctx, msg, rnd)
    }
}

impl std::fmt::Debug for SpaceKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let fp = self.fingerprint();
        write!(
            f,
            "SpaceKey({:02x}{:02x}{:02x}{:02x}..)",
            fp[0], fp[1], fp[2], fp[3]
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_space_key_is_named_by_the_hash_of_its_bytes_alone() {
        let k = SpaceKey::from_seed(&[5; 32]);
        assert_eq!(k.public_key().len(), PUBLIC_LEN);
        assert_eq!(k.fingerprint(), *blake3::hash(k.public_key()).as_bytes());
        // not the identity suite's fingerprint, which hashes the algorithm
        assert_ne!(
            k.fingerprint(),
            Algorithm::MlDsa44.fingerprint(k.public_key())
        );
    }

    #[test]
    fn it_signs_under_its_contexts_and_nothing_else() {
        let k = SpaceKey::from_seed(&[5; 32]);
        let id = [9u8; 32];
        let s = k.sign(ENTRY_CONTEXT, &id).unwrap();
        assert_eq!(s.len(), SIGNATURE_LEN);
        assert!(verify(k.public_key(), ENTRY_CONTEXT, &id, &s).is_ok());
        assert!(verify(k.public_key(), CALL_KEY_CONTEXT, &id, &s).is_err());
        assert!(verify(k.public_key(), crate::suite::OBJECT_CONTEXT, &id, &s).is_err());
        assert!(verify(k.public_key(), ENTRY_CONTEXT, &[8; 32], &s).is_err());
        // hedged: two signatures of one message differ, and both verify
        let t = k.sign(ENTRY_CONTEXT, &id).unwrap();
        assert_ne!(s, t);
        assert!(verify(k.public_key(), ENTRY_CONTEXT, &id, &t).is_ok());
        // a signature of another length is no signature
        assert!(verify(k.public_key(), ENTRY_CONTEXT, &id, &s[..2419]).is_err());
    }

    #[test]
    fn weak_keys_and_other_lengths_are_refused() {
        let k = SpaceKey::from_seed(&[5; 32]);
        assert!(!refuses(k.public_key()));
        assert!(refuses(&k.public_key()[..1311]));
        // t1 all 0 or all 1023: weak, whatever rho is
        let mut weak = vec![0u8; PUBLIC_LEN];
        weak[..32].copy_from_slice(&k.public_key()[..32]);
        assert!(refuses(&weak));
        let mut ones = weak.clone();
        ones[32..].fill(0xff);
        assert!(refuses(&ones));
    }
}
