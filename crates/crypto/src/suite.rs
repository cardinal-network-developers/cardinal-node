//! The identity suite's signatures (`crypto.md#the-identity-suite`):
//! roots, SLH-DSA-SHAKE-128s **and** Ed25519 (`algorithms/root-1.md`), and
//! device and admin keys, ML-DSA-44 (`algorithms/ml-dsa-44.md`), each
//! named by a fingerprint that hashes its algorithm id
//! (`crypto.md#fingerprints`).
//!
//! Both sign in their pure forms, hedged, under a context string
//! (`crypto.md#context-strings`), and every signature made here is
//! verified against its public key before it is given back: one that
//! fails is discarded and the signing fails (`crypto.md#verify-before-release`,
//! D195). Keys that sign nothing are refused wherever they are named:
//! an ML-DSA-44 key whose `t1` has every coefficient 0 or 1023, and a
//! root whose Ed25519 half is of small order (`crypto.md#weak-keys`).
//!
//! Crates: RustCrypto `ml-dsa` 0.1.2 and `slh-dsa` 0.2.0, pinned; the
//! Ed25519 half is `ed25519-zebra`, as everywhere else here.

use ml_dsa::{MlDsa44, B32};
use slh_dsa::Shake128s;
use zeroize::Zeroizing;

use crate::random::random_bytes;
use crate::sign::{is_small_order, verify as ed25519_verify, SigningKey as Ed25519Key};
use crate::Error;

/// The context of an identity entry, a grant, and every other signed
/// object of an identity, over the object's id.
pub const OBJECT_CONTEXT: &[u8] = b"cardinal 2 object";
/// The context of a proof of possession, `add_key` field 5.
pub const ADD_KEY_CONTEXT: &[u8] = b"cardinal 2 add key";
/// The context of the restore `prove`, over the 32 bytes the session's
/// mandatory rekey gives, `derive("restore", ck)` (D350).
pub const RESTORE_CONTEXT: &[u8] = b"cardinal 2 restore";

/// Length of an ML-DSA-44 public key.
pub const ML_DSA_44_PUBLIC_LEN: usize = 1312;
/// Length of an ML-DSA-44 signature.
pub const ML_DSA_44_SIGNATURE_LEN: usize = 2420;
/// Length of a root key: SLH-DSA-SHAKE-128s (32) then Ed25519 (32).
pub const ROOT_PUBLIC_LEN: usize = 64;
/// Length of a root signature: SLH-DSA-SHAKE-128s (7856) then Ed25519 (64).
pub const ROOT_SIGNATURE_LEN: usize = 7920;
/// Length of the SLH-DSA-SHAKE-128s half of a root signature.
const SLH_SIGNATURE_LEN: usize = 7856;
/// Length of a root's private key material: the three 16-byte seeds of
/// `slh_keygen_internal`, then the Ed25519 private key.
pub const ROOT_MATERIAL_LEN: usize = 80;

/// The draft algorithm ids, `BLAKE3("cardinal draft algorithm: " ||
/// short name)`, until the freeze names each by its document's hash
/// (D200).
fn draft_algorithm(name: &str) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"cardinal draft algorithm: ");
    h.update(name.as_bytes());
    *h.finalize().as_bytes()
}

/// The algorithms of the identity suite, each named by its algorithm id.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Algorithm {
    /// `algorithms/root-1.md`: SLH-DSA-SHAKE-128s and Ed25519, roots only.
    Root1,
    /// `algorithms/ml-dsa-44.md`: device and admin keys.
    MlDsa44,
}

impl Algorithm {
    /// The algorithm id: until the freeze, its draft name.
    pub fn id(self) -> [u8; 32] {
        match self {
            Algorithm::Root1 => draft_algorithm("root 1"),
            Algorithm::MlDsa44 => draft_algorithm("ML-DSA-44"),
        }
    }

    /// The algorithm an id names, if this software has it.
    pub fn from_id(id: &[u8; 32]) -> Option<Algorithm> {
        [Algorithm::Root1, Algorithm::MlDsa44]
            .into_iter()
            .find(|a| a.id() == *id)
    }

    /// The length of its public keys.
    pub fn public_len(self) -> usize {
        match self {
            Algorithm::Root1 => ROOT_PUBLIC_LEN,
            Algorithm::MlDsa44 => ML_DSA_44_PUBLIC_LEN,
        }
    }

    /// The length of its signatures.
    pub fn signature_len(self) -> usize {
        match self {
            Algorithm::Root1 => ROOT_SIGNATURE_LEN,
            Algorithm::MlDsa44 => ML_DSA_44_SIGNATURE_LEN,
        }
    }

    /// The fingerprint of `key` under this algorithm.
    pub fn fingerprint(self, key: &[u8]) -> [u8; 32] {
        fingerprint(&self.id(), key)
    }

    /// Whether `key`, of the right length, signs nothing: a weak ML-DSA-44
    /// key, or a root whose Ed25519 half is of small order. A key of
    /// another length is refused as well.
    pub fn is_weak(self, key: &[u8]) -> bool {
        if key.len() != self.public_len() {
            return true;
        }
        match self {
            Algorithm::MlDsa44 => ml_dsa_44_is_weak(key),
            Algorithm::Root1 => {
                let ed: [u8; 32] = key[32..].try_into().expect("64 bytes");
                is_small_order(&ed)
            }
        }
    }

    /// Verifies `signature` by `key` of `msg` under `ctx`, as this
    /// algorithm's document says, refusing a key of another length or a
    /// weak one.
    pub fn verify(self, key: &[u8], ctx: &[u8], msg: &[u8], signature: &[u8]) -> Result<(), Error> {
        if self.is_weak(key) || signature.len() != self.signature_len() {
            return Err(Error::BadSignature);
        }
        match self {
            Algorithm::MlDsa44 => ml_dsa_44_verify(key, ctx, msg, signature),
            Algorithm::Root1 => root_verify(key, ctx, msg, signature),
        }
    }
}

/// `fingerprint(key) = BLAKE3(algorithm id || key)`, over the whole public
/// key (`crypto.md#fingerprints`, D185).
pub fn fingerprint(algorithm: &[u8; 32], key: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(algorithm);
    h.update(key);
    *h.finalize().as_bytes()
}

/// `0 || len(ctx) || ctx || M`, what both halves of a root sign
/// (`algorithms/root-1.md`), and what FIPS 204 and 205 feed their internal
/// functions in the pure forms.
pub fn prefixed(ctx: &[u8], msg: &[u8]) -> Vec<u8> {
    assert!(ctx.len() <= 255, "a context is at most 255 bytes");
    let mut m = Vec::with_capacity(2 + ctx.len() + msg.len());
    m.push(0);
    m.push(ctx.len() as u8);
    m.extend_from_slice(ctx);
    m.extend_from_slice(msg);
    m
}

// ---------------------------------------------------------------- ML-DSA-44

/// Whether an ML-DSA-44 public key is weak: its `t1`, decoded, has every
/// coefficient 0 or 1023, so anyone can sign as it
/// (`algorithms/ml-dsa-44.md#weak-keys`). `t1` is the 1,280 bytes after
/// `rho`, four polynomials of 256 coefficients packed 10 bits each, least
/// significant bit first (FIPS 204, `SimpleBitPack`); 0 and 1023 are the
/// ten bits all clear and all set.
pub fn ml_dsa_44_is_weak(key: &[u8]) -> bool {
    if key.len() != ML_DSA_44_PUBLIC_LEN {
        return true;
    }
    let t1 = &key[32..];
    t1.chunks_exact(5).all(|b| {
        let w = u64::from(b[0])
            | u64::from(b[1]) << 8
            | u64::from(b[2]) << 16
            | u64::from(b[3]) << 24
            | u64::from(b[4]) << 32;
        (0..4).all(|i| matches!((w >> (10 * i)) & 0x3ff, 0 | 0x3ff))
    })
}

fn ml_dsa_44_verify(key: &[u8], ctx: &[u8], msg: &[u8], signature: &[u8]) -> Result<(), Error> {
    let enc =
        ml_dsa::EncodedVerifyingKey::<MlDsa44>::try_from(key).map_err(|_| Error::BadSignature)?;
    let vk = ml_dsa::VerifyingKey::<MlDsa44>::decode(&enc);
    let sig = ml_dsa::Signature::<MlDsa44>::try_from(signature).map_err(|_| Error::BadSignature)?;
    match vk.verify_with_context(msg, ctx, &sig) {
        true => Ok(()),
        false => Err(Error::BadSignature),
    }
}

/// An ML-DSA-44 device or admin key (`algorithms/ml-dsa-44.md`), kept as
/// the 32-byte seed `ξ` of `ML-DSA.KeyGen_internal`.
pub struct DeviceKey {
    key: ml_dsa::SigningKey<MlDsa44>,
    public: Vec<u8>,
    fingerprint: [u8; 32],
}

impl DeviceKey {
    /// A new key from the operating system's random source. A weak key
    /// is never made: one is drawn again (it would take 2^1000 tries).
    pub fn generate() -> DeviceKey {
        loop {
            let seed = Zeroizing::new(random_bytes::<32>());
            let k = DeviceKey::from_seed(&seed);
            if !ml_dsa_44_is_weak(&k.public) {
                return k;
            }
        }
    }

    /// The key whose seed `ξ` is `seed`.
    pub fn from_seed(seed: &[u8; 32]) -> DeviceKey {
        let key = ml_dsa::SigningKey::<MlDsa44>::from_seed(&B32::from(*seed));
        use ml_dsa::signature::Keypair;
        let public = key.verifying_key().encode().to_vec();
        let fingerprint = Algorithm::MlDsa44.fingerprint(&public);
        DeviceKey {
            key,
            public,
            fingerprint,
        }
    }

    /// The seed `ξ`, for storage.
    pub fn seed(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new((*self.key.as_seed()).into())
    }

    /// The whole public key, 1,312 bytes.
    pub fn public_key(&self) -> &[u8] {
        &self.public
    }

    /// Its fingerprint, which names it everywhere but where the whole key
    /// is carried.
    pub fn fingerprint(&self) -> [u8; 32] {
        self.fingerprint
    }

    /// Signs `msg` under `ctx`, hedged: `ML-DSA.Sign` with 32 fresh random
    /// bytes `rnd`. The signature is verified before it is given back.
    pub fn sign(&self, ctx: &[u8], msg: &[u8]) -> Result<Vec<u8>, Error> {
        let rnd = Zeroizing::new(random_bytes::<32>());
        self.sign_with_rnd(ctx, msg, &rnd)
    }

    /// [`sign`](Self::sign) with a given `rnd`, through
    /// `ML-DSA.Sign_internal`: for test vectors (D195).
    #[cfg(any(test, feature = "test-rng"))]
    pub fn sign_fixed(&self, ctx: &[u8], msg: &[u8], rnd: &[u8; 32]) -> Result<Vec<u8>, Error> {
        self.sign_with_rnd(ctx, msg, rnd)
    }

    fn sign_with_rnd(&self, ctx: &[u8], msg: &[u8], rnd: &[u8; 32]) -> Result<Vec<u8>, Error> {
        if ctx.len() > 255 {
            return Err(Error::BadSignature);
        }
        let head = [0u8, ctx.len() as u8];
        let sig = self
            .key
            .expanded_key()
            .sign_internal(&[&head, ctx, msg], &B32::from(*rnd))
            .encode()
            .to_vec();
        // verify before release (D195)
        Algorithm::MlDsa44.verify(&self.public, ctx, msg, &sig)?;
        Ok(sig)
    }
}

impl std::fmt::Debug for DeviceKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceKey")
            .field("fingerprint", &hex_short(&self.fingerprint))
            .finish()
    }
}

// ------------------------------------------------------------------- roots

fn root_verify(key: &[u8], ctx: &[u8], msg: &[u8], signature: &[u8]) -> Result<(), Error> {
    let slh = slh_dsa::VerifyingKey::<Shake128s>::try_from(&key[..32])
        .map_err(|_| Error::BadSignature)?;
    let slh_sig = slh_dsa::Signature::<Shake128s>::try_from(&signature[..SLH_SIGNATURE_LEN])
        .map_err(|_| Error::BadSignature)?;
    slh.try_verify_with_context(msg, ctx, &slh_sig)
        .map_err(|_| Error::BadSignature)?;
    let ed: [u8; 32] = key[32..].try_into().expect("64 bytes");
    let ed_sig: [u8; 64] = signature[SLH_SIGNATURE_LEN..]
        .try_into()
        .expect("7920 bytes");
    ed25519_verify(&ed, &prefixed(ctx, msg), &ed_sig)
}

/// A root key (`algorithms/root-1.md`): SLH-DSA-SHAKE-128s and Ed25519
/// together. A signature by it is both, over the same bytes, and counts
/// only if both verify.
pub struct RootKey {
    material: Zeroizing<[u8; ROOT_MATERIAL_LEN]>,
    slh: slh_dsa::SigningKey<Shake128s>,
    ed: Ed25519Key,
    public: [u8; ROOT_PUBLIC_LEN],
    fingerprint: [u8; 32],
}

impl RootKey {
    /// The root from 80 bytes of private key material: the three 16-byte
    /// seeds of `slh_keygen_internal` (`SK.seed`, `SK.prf`, `PK.seed`), then
    /// the Ed25519 private key (RFC 8032). A recovery phrase's or a
    /// persona's entropy gives them, as `derive("root key", entropy)`.
    pub fn from_material(material: &[u8; ROOT_MATERIAL_LEN]) -> RootKey {
        let slh = slh_dsa::SigningKey::<Shake128s>::slh_keygen_internal(
            &material[..16],
            &material[16..32],
            &material[32..48],
        );
        let seed: [u8; 32] = material[48..].try_into().expect("80 bytes");
        let ed = Ed25519Key::from_seed(&seed);
        let mut public = [0u8; ROOT_PUBLIC_LEN];
        public[..32]
            .copy_from_slice(&AsRef::<slh_dsa::VerifyingKey<Shake128s>>::as_ref(&slh).to_bytes());
        public[32..].copy_from_slice(&ed.public_key());
        RootKey {
            material: Zeroizing::new(*material),
            fingerprint: Algorithm::Root1.fingerprint(&public),
            slh,
            ed,
            public,
        }
    }

    /// A new root from the operating system's random source: for tests and
    /// for software that keeps no phrase.
    pub fn generate() -> RootKey {
        let m = Zeroizing::new(random_bytes::<ROOT_MATERIAL_LEN>());
        RootKey::from_material(&m)
    }

    /// Its 80 bytes of private key material, for storage.
    pub fn material(&self) -> Zeroizing<[u8; ROOT_MATERIAL_LEN]> {
        self.material.clone()
    }

    /// The whole root key, 64 bytes.
    pub fn public_key(&self) -> &[u8; ROOT_PUBLIC_LEN] {
        &self.public
    }

    /// Its fingerprint.
    pub fn fingerprint(&self) -> [u8; 32] {
        self.fingerprint
    }

    /// Whether its Ed25519 half is of small order, so that it signs
    /// nothing.
    pub fn is_weak(&self) -> bool {
        Algorithm::Root1.is_weak(&self.public)
    }

    /// Signs `msg` under `ctx`: SLH-DSA hedged, with a fresh `opt_rand`,
    /// and Ed25519 over `0 || len(ctx) || ctx || msg`. Verified, both
    /// halves, before it is given back.
    pub fn sign(&self, ctx: &[u8], msg: &[u8]) -> Result<Vec<u8>, Error> {
        let opt_rand = Zeroizing::new(random_bytes::<16>());
        self.sign_with_rand(ctx, msg, &opt_rand)
    }

    /// [`sign`](Self::sign) with a given `opt_rand`, through
    /// `slh_sign_internal`: for test vectors (D195).
    #[cfg(any(test, feature = "test-rng"))]
    pub fn sign_fixed(
        &self,
        ctx: &[u8],
        msg: &[u8],
        opt_rand: &[u8; 16],
    ) -> Result<Vec<u8>, Error> {
        self.sign_with_rand(ctx, msg, opt_rand)
    }

    fn sign_with_rand(
        &self,
        ctx: &[u8],
        msg: &[u8],
        opt_rand: &[u8; 16],
    ) -> Result<Vec<u8>, Error> {
        if ctx.len() > 255 {
            return Err(Error::BadSignature);
        }
        let m = prefixed(ctx, msg);
        let slh = self.slh.slh_sign_internal(&[&m], Some(opt_rand));
        let mut sig = Vec::with_capacity(ROOT_SIGNATURE_LEN);
        sig.extend_from_slice(&slh_dsa::signature::SignatureEncoding::to_bytes(&slh));
        sig.extend_from_slice(&self.ed.sign(&m));
        // verify before release (D195)
        Algorithm::Root1.verify(&self.public, ctx, msg, &sig)?;
        Ok(sig)
    }
}

impl Clone for RootKey {
    fn clone(&self) -> RootKey {
        RootKey::from_material(&self.material)
    }
}

impl std::fmt::Debug for RootKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RootKey")
            .field("fingerprint", &hex_short(&self.fingerprint))
            .finish()
    }
}

fn hex_short(b: &[u8]) -> String {
    b.iter()
        .take(8)
        .map(|x| format!("{x:02x}"))
        .collect::<String>()
        + ".."
}

/// A key of an identity that signs: its root, or a device or admin key.
pub trait IdentitySigner: Send + Sync {
    /// Its fingerprint, which names it in signature records and ops.
    fn fingerprint(&self) -> [u8; 32];
    /// Its algorithm.
    fn algorithm(&self) -> Algorithm;
    /// The whole public key.
    fn public_bytes(&self) -> &[u8];
    /// Signs `msg` under `ctx`, hedged, verified before release.
    fn sign_ctx(&self, ctx: &[u8], msg: &[u8]) -> Result<Vec<u8>, Error>;
}

impl IdentitySigner for RootKey {
    fn fingerprint(&self) -> [u8; 32] {
        self.fingerprint
    }
    fn algorithm(&self) -> Algorithm {
        Algorithm::Root1
    }
    fn public_bytes(&self) -> &[u8] {
        &self.public
    }
    fn sign_ctx(&self, ctx: &[u8], msg: &[u8]) -> Result<Vec<u8>, Error> {
        self.sign(ctx, msg)
    }
}

impl IdentitySigner for DeviceKey {
    fn fingerprint(&self) -> [u8; 32] {
        self.fingerprint
    }
    fn algorithm(&self) -> Algorithm {
        Algorithm::MlDsa44
    }
    fn public_bytes(&self) -> &[u8] {
        &self.public
    }
    fn sign_ctx(&self, ctx: &[u8], msg: &[u8]) -> Result<Vec<u8>, Error> {
        self.sign(ctx, msg)
    }
}

/// Signs a signed object of an identity by `key` as its one signer, under
/// `cardinal 2 object` over its id (`encoding.md#signed-objects`); the
/// signature record names the key by fingerprint. Replaces whatever
/// signatures it bore.
pub fn sign_identity_object(
    obj: &mut cardinal_encoding::SignedObject,
    key: &dyn IdentitySigner,
) -> Result<(), Error> {
    let fp = key.fingerprint();
    let id = cardinal_encoding::object_id(obj.body(), &[fp]);
    let signature = key.sign_ctx(OBJECT_CONTEXT, &id)?;
    let mut signed = cardinal_encoding::SignedObject::from_body(obj.body().to_vec())
        .map_err(|_| Error::BadSignature)?;
    signed.add_signature(cardinal_encoding::ObjectSignature::new(fp, signature));
    *obj = signed;
    Ok(())
}

/// Verifies the signature record `sig` of a signed object of an identity,
/// whose key, found by its fingerprint, is `public` of `algorithm`: the
/// fingerprint must be that key's, and the signature of the length its
/// algorithm gives, over the id under `cardinal 2 object`.
pub fn verify_identity_signature(
    obj: &cardinal_encoding::SignedObject,
    sig: &cardinal_encoding::ObjectSignature,
    algorithm: Algorithm,
    public: &[u8],
) -> Result<(), Error> {
    if algorithm.fingerprint(public) != sig.key {
        return Err(Error::BadSignature);
    }
    algorithm.verify(public, OBJECT_CONTEXT, &obj.id(), &sig.signature)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn algorithm_ids_are_the_draft_names() {
        assert_eq!(
            Algorithm::Root1.id(),
            *blake3::hash(b"cardinal draft algorithm: root 1").as_bytes()
        );
        assert_eq!(
            Algorithm::MlDsa44.id(),
            *blake3::hash(b"cardinal draft algorithm: ML-DSA-44").as_bytes()
        );
        assert_eq!(
            Algorithm::from_id(&Algorithm::Root1.id()),
            Some(Algorithm::Root1)
        );
        assert_eq!(Algorithm::from_id(&[0; 32]), None);
    }

    #[test]
    fn a_device_key_signs_under_a_context_and_nothing_else() {
        let k = DeviceKey::from_seed(&[7; 32]);
        assert_eq!(k.public_key().len(), 1312);
        assert_eq!(
            k.fingerprint(),
            *blake3::hash(&[&Algorithm::MlDsa44.id()[..], k.public_key()].concat()).as_bytes()
        );
        let sig = k.sign(OBJECT_CONTEXT, b"id").unwrap();
        assert_eq!(sig.len(), 2420);
        let v =
            |ctx: &[u8], m: &[u8], s: &[u8]| Algorithm::MlDsa44.verify(k.public_key(), ctx, m, s);
        assert!(v(OBJECT_CONTEXT, b"id", &sig).is_ok());
        assert!(v(ADD_KEY_CONTEXT, b"id", &sig).is_err());
        assert!(v(OBJECT_CONTEXT, b"ie", &sig).is_err());
        // hedged: signing twice gives other bytes, both good
        let again = k.sign(OBJECT_CONTEXT, b"id").unwrap();
        assert_ne!(sig, again);
        assert!(v(OBJECT_CONTEXT, b"id", &again).is_ok());
        // the seed gives the key back
        assert_eq!(DeviceKey::from_seed(&k.seed()).public_key(), k.public_key());
        // as a root it is no key
        assert!(Algorithm::Root1
            .verify(k.public_key(), OBJECT_CONTEXT, b"id", &sig)
            .is_err());
    }

    /// D195 #3: a key whose `t1` is all 0 or 1023 is weak and signs
    /// nothing, whatever the signature.
    #[test]
    fn a_weak_ml_dsa_key_signs_nothing() {
        let k = DeviceKey::from_seed(&[7; 32]);
        assert!(!ml_dsa_44_is_weak(k.public_key()));
        let mut weak = k.public_key().to_vec();
        for b in &mut weak[32..] {
            *b = 0;
        }
        assert!(ml_dsa_44_is_weak(&weak));
        for b in &mut weak[32..] {
            *b = 0xff;
        }
        assert!(ml_dsa_44_is_weak(&weak));
        // a mix of the two, coefficient by coefficient: 0, 1023, 0, 1023
        let mut mixed = k.public_key().to_vec();
        for c in mixed[32..].chunks_exact_mut(5) {
            c.copy_from_slice(&[0x00, 0xfc, 0x0f, 0xc0, 0xff]);
        }
        assert!(ml_dsa_44_is_weak(&mixed));
        // one coefficient off makes it an ordinary key
        mixed[40] ^= 1;
        assert!(!ml_dsa_44_is_weak(&mixed));
        assert!(ml_dsa_44_is_weak(&weak[..1311]), "of another length");
        let sig = k.sign(OBJECT_CONTEXT, b"m").unwrap();
        weak[..32].copy_from_slice(&k.public_key()[..32]);
        assert!(Algorithm::MlDsa44
            .verify(&weak, OBJECT_CONTEXT, b"m", &sig)
            .is_err());
    }

    /// D184: a root signature is SLH-DSA and Ed25519 over the same bytes,
    /// valid only if both verify.
    #[test]
    fn a_root_signs_twice_and_counts_only_if_both_halves_verify() {
        let material: [u8; 80] = std::array::from_fn(|i| i as u8);
        let r = RootKey::from_material(&material);
        assert_eq!(r.public_key().len(), 64);
        let sig = r.sign_fixed(OBJECT_CONTEXT, b"id", &[3; 16]).unwrap();
        assert_eq!(sig.len(), 7920);
        let v = |s: &[u8]| Algorithm::Root1.verify(r.public_key(), OBJECT_CONTEXT, b"id", s);
        assert!(v(&sig).is_ok());
        // the Ed25519 half signs 0 || len(ctx) || ctx || M as a message
        let ed: [u8; 32] = r.public_key()[32..].try_into().unwrap();
        let ed_sig: [u8; 64] = sig[7856..].try_into().unwrap();
        assert!(ed25519_verify(&ed, &prefixed(OBJECT_CONTEXT, b"id"), &ed_sig).is_ok());
        // either half wrong, and it is no signature
        let mut bad = sig.clone();
        bad[7900] ^= 1;
        assert!(v(&bad).is_err());
        let mut bad = sig.clone();
        bad[100] ^= 1;
        assert!(v(&bad).is_err());
        // another root's Ed25519 half beside this SLH-DSA half
        let other = RootKey::from_material(&[9; 80]);
        let mut mixed = *r.public_key();
        mixed[32..].copy_from_slice(&other.public_key()[32..]);
        assert!(Algorithm::Root1
            .verify(&mixed, OBJECT_CONTEXT, b"id", &sig)
            .is_err());
        // a root whose Ed25519 half is of small order signs nothing
        let mut small = *r.public_key();
        small[32..].copy_from_slice(&[0; 32]);
        small[32] = 1;
        assert!(Algorithm::Root1.is_weak(&small));
        assert!(!r.is_weak());
    }

    /// Sizes and times of a signature of each kind, signing (hedged,
    /// verified before release) and verifying: run by hand, in release,
    /// `cargo test -p cardinal-crypto --release --lib timings -- --ignored
    /// --nocapture`.
    #[test]
    #[ignore]
    fn timings() {
        use std::time::Instant;
        fn median(mut v: Vec<f64>) -> f64 {
            v.sort_by(|a, b| a.partial_cmp(b).unwrap());
            v[v.len() / 2]
        }
        let time = |n: usize, f: &mut dyn FnMut()| {
            f();
            median(
                (0..n)
                    .map(|_| {
                        let t = Instant::now();
                        f();
                        t.elapsed().as_secs_f64() * 1e3
                    })
                    .collect(),
            )
        };
        let msg = [7u8; 32];
        let d = DeviceKey::from_seed(&[1; 32]);
        let sig = d.sign(OBJECT_CONTEXT, &msg).unwrap();
        let ds = time(200, &mut || drop(d.sign(OBJECT_CONTEXT, &msg).unwrap()));
        let dv = time(200, &mut || {
            Algorithm::MlDsa44
                .verify(d.public_key(), OBJECT_CONTEXT, &msg, &sig)
                .unwrap()
        });
        let r = RootKey::from_material(&[2; 80]);
        let rk = time(5, &mut || drop(RootKey::from_material(&[2; 80])));
        let rsig = r.sign(OBJECT_CONTEXT, &msg).unwrap();
        let rs = time(5, &mut || drop(r.sign(OBJECT_CONTEXT, &msg).unwrap()));
        let rv = time(50, &mut || {
            Algorithm::Root1
                .verify(r.public_key(), OBJECT_CONTEXT, &msg, &rsig)
                .unwrap()
        });
        let e = crate::sign::SigningKey::from_seed(&[3; 32]);
        let es = e.sign(&msg);
        let esign = time(500, &mut || {
            std::hint::black_box(e.sign(&msg));
        });
        let ev = time(500, &mut || {
            crate::sign::verify(&e.public_key(), &msg, &es).unwrap()
        });
        println!("kind\tpublic key\tsignature\tsign ms (median)\tverify ms (median)");
        println!(
            "ML-DSA-44 device key\t{}\t{}\t{ds:.3}\t{dv:.3}",
            d.public_key().len(),
            sig.len()
        );
        println!(
            "root (SLH-DSA-SHAKE-128s + Ed25519)\t{}\t{}\t{rs:.1}\t{rv:.3}",
            r.public_key().len(),
            rsig.len()
        );
        println!("root key generation from material\t\t\t{rk:.1}\t");
        println!(
            "Ed25519 space key (suite 1)\t32\t{}\t{esign:.4}\t{ev:.4}",
            es.len()
        );
    }
}
