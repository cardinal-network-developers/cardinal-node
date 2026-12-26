//! Generates and checks the cryptographic test vectors in `vectors/`.
//!
//! Run `CARDINAL2_WRITE_VECTORS=1 cargo test -p cardinal-crypto vectors` to
//! rewrite the files after an intentional change; otherwise each test fails
//! if its file differs from what this implementation produces.

use cardinal_encoding::{decode, Record, SignedObject};
use curve25519_dalek::constants::EIGHT_TORSION;
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use serde_json::{json, Value as Json};
use sha2::{Digest, Sha512};

use crate::aead::{chacha20poly1305_encrypt, xchacha20poly1305_encrypt};
use crate::bip39::{entropy_to_words, RecoveryPhrase};
use crate::cpace::{Cpace, Role};
use crate::seal::{open, seal_deterministic};
use crate::{
    derive, derive_into, derive_parts, hash, keyed_hash, verify, HybridKeyPair, Purpose,
    SigningKey, X25519Secret,
};

fn check_or_write(name: &str, value: Json) {
    let text = serde_json::to_string_pretty(&value).unwrap() + "\n";
    let path = // CARDINAL2_VECTORS names the folder where a test runs away from
        // the source, as on another system.
        std::env::var_os("CARDINAL2_VECTORS")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors"))
        .join(name);
    if std::env::var_os("CARDINAL2_WRITE_VECTORS").is_some() {
        std::fs::write(&path, text).unwrap();
        return;
    }
    let existing = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "{}: {e}; run with CARDINAL2_WRITE_VECTORS=1",
            path.display()
        )
    });
    assert!(
        existing == text,
        "{} is out of date with the implementation",
        path.display()
    );
}

fn hx(b: impl AsRef<[u8]>) -> String {
    hex::encode(b)
}

/// The text rendering of an encoding (`encoding.md#text-rendering`), for
/// people, beside its hex: the strict form of `vectors/README.md`.
fn tx(b: impl AsRef<[u8]>) -> String {
    cardinal_encoding::decode(b.as_ref()).unwrap().to_string()
}

/// Deterministic test inputs: `BLAKE3("cardinal test vector " || label)`
/// extended to `n` bytes.
fn fixed(label: &str, n: usize) -> Vec<u8> {
    let mut h = blake3::Hasher::new();
    h.update(b"cardinal test vector ");
    h.update(label.as_bytes());
    let mut out = vec![0u8; n];
    h.finalize_xof().fill(&mut out);
    out
}

fn fixed32(label: &str) -> [u8; 32] {
    fixed(label, 32).try_into().unwrap()
}

#[test]
fn derive_vectors() {
    let material = b"cardinal test material";
    let mut derivations = Vec::new();
    for p in Purpose::ALL {
        let mut long = [0u8; 96];
        derive_into(p, material, &mut long);
        derivations.push(json!({
            "purpose": p.as_str(),
            "context": p.context(),
            "material_hex": hx(material),
            "derive": hx(*derive(p, material)),
            "derive_96": hx(long),
        }));
    }
    let key = fixed32("keyed hash key");
    check_or_write(
        "derive.json",
        json!({
            "description": "derive(purpose, material) = BLAKE3.derive_key(\"cardinal 2 \" || purpose, material); 'derive' is the 32-byte output, 'derive_96' the first 96 bytes of the extended output (used for hybrid keys from a seed). hash = BLAKE3, keyed_hash = BLAKE3 keyed mode.",
            "derivations": derivations,
            "hash": [
                { "input_hex": "", "output": hx(hash(b"")) },
                { "input_hex": hx(b"cardinal"), "output": hx(hash(b"cardinal")) },
            ],
            "keyed_hash": [
                { "key": hx(key), "input_hex": hx(b"cardinal 2 pair confirm"), "output": hx(keyed_hash(&key, b"cardinal 2 pair confirm")) },
            ],
        }),
    );
}

/// `crypto.md#derivations` lists `presence`, `one-time` and `pairing
/// channel`, so the derivation vectors have them, as every purpose the
/// specification uses; and the blob vectors hold nothing of public
/// spaces, which are gone (D102).
#[test]
fn every_purpose_has_a_vector_and_no_public_space_does() {
    let folder = std::env::var_os("CARDINAL2_VECTORS")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors"));
    let derive = std::fs::read_to_string(folder.join("derive.json")).unwrap();
    for p in [
        Purpose::Presence,
        Purpose::OneTime,
        Purpose::PairingChannel,
        Purpose::PairTyperKey,
        Purpose::PairShowerKey,
    ] {
        assert!(Purpose::ALL.contains(&p), "{p:?}");
        assert!(derive.contains(&format!("\"{}\"", p.context())), "{p:?}");
    }
    assert_eq!(Purpose::ALL.len(), 21, "every purpose of crypto.md's table");
    let blob = std::fs::read_to_string(folder.join("blob.json")).unwrap();
    assert!(!blob.contains("public_id") && !blob.contains("public_key"));
}

#[test]
fn hybrid_vectors() {
    let mut cases = Vec::new();
    for label in ["hybrid seed 1", "hybrid seed 2"] {
        let seed = fixed(label, 32);
        let kp = HybridKeyPair::from_seed(&seed);
        let secret = kp.secret_bytes();
        let public = kp.public_key();
        cases.push(json!({
            "seed": hx(&seed),
            "x25519_private": hx(&secret[..32]),
            "mlkem_seed_d_z": hx(&secret[32..]),
            "x25519_public": hx(public.x25519()),
            "mlkem_encapsulation_key": hx(public.kem().as_bytes()),
            "public_key_record": hx(public.encode()),
            "public_key_record_text": tx(public.encode()),
            "fingerprint": hx(public.fingerprint()),
        }));
    }
    // Refused: a coefficient of 3329, which encodes 0 a second way. The
    // record's bytes end with the encapsulation key, twelve bits to a
    // coefficient, the low bits first.
    let kp = HybridKeyPair::from_seed(&fixed("hybrid seed 1", 32));
    let mut out_of_range = kp.public_key().encode();
    let at = out_of_range.len() - crate::kem::PUBLIC_KEY_LEN;
    assert_eq!(out_of_range[at..], kp.public_key().kem().as_bytes()[..]);
    out_of_range[at] = 0x01;
    out_of_range[at + 1] = (out_of_range[at + 1] & 0xf0) | 0x0d;
    assert!(crate::HybridPublicKey::decode(&out_of_range).is_err());

    check_or_write(
        "hybrid.json",
        json!({
            "refused": [{
                "public_key_record": hx(&out_of_range),
                "valid": false,
                "note": "seed 1's record, the first coefficient of its encapsulation key written as 3329, which is out of range (FIPS 203's modulus check, crypto.md#hybrid-public-keys)",
            }],
            "description": "Hybrid key pairs from a seed (crypto.md#hybrid-public-keys): 96 bytes of derive(\"hybrid key\", seed); the first 32 are the X25519 private key, the next 64 the ML-KEM-768 KeyGen_internal seed d || z. The public key record is {1: x25519 public, 2: ML-KEM-768 encapsulation key}; the fingerprint is BLAKE3 of its encoding. A record under 'refused' is malformed.",
            "cases": cases,
        }),
    );
}

#[test]
fn seal_vectors() {
    let mut cases = Vec::new();
    for (label, plaintext, context) in [
        (
            "seal 1",
            b"a sealed secret".to_vec(),
            b"cardinal test context".to_vec(),
        ),
        ("seal 2", Vec::new(), Vec::new()),
        (
            "seal 3",
            fixed("seal 3 plaintext", 100),
            Record::new().with(0, 3u32).encode(),
        ),
    ] {
        let recipient_seed = fixed(&format!("{label} recipient"), 32);
        let kp = HybridKeyPair::from_seed(&recipient_seed);
        let e = fixed32(&format!("{label} ephemeral"));
        let m = fixed32(&format!("{label} mlkem m"));
        let sealed = seal_deterministic(kp.public_key(), &plaintext, &context, &e, &m);

        // Intermediates, recomputed step by step from crypto.md#sealing.
        let eph = X25519Secret::from_bytes(&e);
        let (ct, ss_kem) = kp.public_key().kem().encapsulate_deterministic(&m);
        let ss_dh = eph.diffie_hellman(kp.public_key().x25519());
        let fp = kp.public_key().fingerprint();
        let k = derive_parts(
            Purpose::Seal,
            &[
                &ss_kem[..],
                &ss_dh[..],
                &eph.public_key(),
                &ct,
                &fp,
                &hash(&context),
            ],
        );
        assert_eq!(sealed.ephemeral, eph.public_key());
        assert_eq!(*sealed.kem_ciphertext, ct);
        assert_eq!(
            sealed.ciphertext,
            chacha20poly1305_encrypt(&k, &[0; 12], &context, &plaintext)
        );
        assert_eq!(&open(&kp, &sealed, &context).unwrap()[..], &plaintext[..]);

        cases.push(json!({
            "recipient_seed": hx(&recipient_seed),
            "recipient_fingerprint": hx(fp),
            "plaintext": hx(&plaintext),
            "context": hx(&context),
            "ephemeral_private": hx(e),
            "mlkem_m": hx(m),
            "ephemeral_public": hx(eph.public_key()),
            "ss_kem": hx(&ss_kem[..]),
            "ss_dh": hx(&ss_dh[..]),
            "key": hx(&k[..]),
            "sealed_record": hx(sealed.encode()),
            "sealed_record_text": tx(sealed.encode()),
        }));
    }
    // Refused: seal 1 with a bit changed in each part, and its context
    // changed. An all-zero X25519 secret is not refused (crypto.md#sealing).
    let seed = fixed("seal 1 recipient", 32);
    let kp = HybridKeyPair::from_seed(&seed);
    let (plaintext, context) = (b"a sealed secret", b"cardinal test context");
    let e = fixed32("seal 1 ephemeral");
    let m = fixed32("seal 1 mlkem m");
    let good = seal_deterministic(kp.public_key(), plaintext, context, &e, &m);
    let changed = |f: &dyn Fn(&mut crate::Sealed)| {
        let mut s = good.clone();
        f(&mut s);
        s
    };
    let refused: Vec<Json> = [
        (
            "a bit of c changed",
            &context[..],
            changed(&|s| s.ciphertext[0] ^= 1),
        ),
        (
            "a bit of the tag changed",
            &context[..],
            changed(&|s| *s.ciphertext.last_mut().unwrap() ^= 1),
        ),
        (
            "a bit of ct changed",
            &context[..],
            changed(&|s| s.kem_ciphertext[0] ^= 1),
        ),
        (
            "a bit of E changed",
            &context[..],
            changed(&|s| s.ephemeral[0] ^= 1),
        ),
        (
            "opened under another context",
            &b"cardinal other context"[..],
            good.clone(),
        ),
    ]
    .into_iter()
    .map(|(note, context, s)| {
        assert!(open(&kp, &s, context).is_err(), "{note}");
        let read = crate::Sealed::decode(&s.encode()).unwrap();
        assert!(open(&kp, &read, context).is_err(), "{note}");
        json!({
            "recipient_seed": hx(&seed),
            "context": hx(context),
            "sealed_record": hx(s.encode()),
            "valid": false,
            "note": note,
        })
    })
    .collect();

    check_or_write(
        "seal.json",
        json!({
            "description": "seal(recipient, plaintext, context) per crypto.md#sealing with fixed randomness: the ephemeral X25519 private key and the ML-KEM-768 Encaps_internal randomness m. The recipient is the hybrid key pair from 'recipient_seed' (see hybrid.json). key = derive(\"seal\", ss_kem || ss_dh || E || ct || fingerprint || BLAKE3(context)); the AEAD is ChaCha20-Poly1305 with a zero nonce and aad = context. 'sealed_record' is {1: E, 2: ct, 3: c}. Each under 'refused' MUST fail to open.",
            "cases": cases,
            "refused": refused,
        }),
    );
}

#[test]
fn aead_vectors() {
    let key = fixed32("aead key");
    let nonce12: [u8; 12] = fixed("aead nonce 12", 12).try_into().unwrap();
    let nonce24: [u8; 24] = fixed("aead nonce 24", 24).try_into().unwrap();
    let aad = b"associated data";
    let pt = b"plaintext for the AEAD vectors";
    check_or_write(
        "aead.json",
        json!({
            "description": "ChaCha20-Poly1305 (RFC 8439) and XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha); ciphertext includes the 16-byte tag.",
            "chacha20poly1305": [{
                "key": hx(key), "nonce": hx(nonce12), "aad": hx(aad), "plaintext": hx(pt),
                "ciphertext": hx(chacha20poly1305_encrypt(&key, &nonce12, aad, pt)),
            }],
            "xchacha20poly1305": [{
                "key": hx(key), "nonce": hx(nonce24), "aad": hx(aad), "plaintext": hx(pt),
                "ciphertext": hx(xchacha20poly1305_encrypt(&key, &nonce24, aad, pt)),
            }],
        }),
    );
}

/// The low-order non-canonical point encodings used by ZIP-215's test set
/// (as in `ed25519-zebra`'s tests): two with a non-canonical sign bit on
/// x = 0, then those from non-canonical y encodings, first six only.
fn low_order_non_canonical_encodings() -> Vec<[u8; 32]> {
    let mut out = Vec::new();
    let mut y1 = [0u8; 32];
    y1[0] = 1;
    y1[31] = 0x80;
    out.push(y1);
    let mut ym1 = [0xffu8; 32];
    ym1[0] = 0xec;
    out.push(ym1);
    for i in 0..19u8 {
        let mut x = [0xffu8; 32];
        x[0] = 237 + i;
        x[31] = 0x7f;
        if CompressedEdwardsY(x).decompress().is_some() {
            out.push(x);
        }
        x[31] |= 0x80;
        if CompressedEdwardsY(x).decompress().is_some() {
            out.push(x);
        }
    }
    out.truncate(6);
    out
}

#[test]
fn ed25519_vectors() {
    // Ordinary signatures.
    let mut signing = Vec::new();
    for (label, msg) in [
        ("ed25519 1", b"".to_vec()),
        ("ed25519 2", b"cardinal".to_vec()),
    ] {
        let seed = fixed32(label);
        let sk = SigningKey::from_seed(&seed);
        let sig = sk.sign(&msg);
        verify(&sk.public_key(), &msg, &sig).unwrap();
        signing.push(json!({ "seed": hx(seed), "public_key": hx(sk.public_key()), "message": hx(&msg), "signature": hx(sig) }));
    }

    // A signed object with two signatures, and the same body signed by the
    // first key alone: another object, with another id.
    let mut obj = SignedObject::new(Record::new().with(0, 2u32).with(1, "signed body"));
    let a = SigningKey::from_seed(&fixed32("object signer a"));
    let b = SigningKey::from_seed(&fixed32("object signer b"));
    crate::sign_object(&mut obj, &[&a, &b]);
    crate::verify_object(&obj).unwrap();
    let mut alone = SignedObject::new(Record::new().with(0, 2u32).with(1, "signed body"));
    a.sign_object(&mut alone);
    crate::verify_object(&alone).unwrap();
    assert_ne!(alone.id(), obj.id());
    let keys: Vec<String> = obj.signatures().iter().map(|s| hx(s.key)).collect();
    let signed_object = json!({
        "signer_seeds": [hx(fixed32("object signer a")), hx(fixed32("object signer b"))],
        "body": hx(obj.body()),
        "keys": keys,
        "id": hx(obj.id()),
        "signing_message": hx(obj.signing_message()),
        "encoding": hx(obj.encode()),
        "text": decode(&obj.encode()).unwrap().to_string(),
        "signed_by_the_first_alone": {
            "id": hx(alone.id()),
            "signing_message": hx(alone.signing_message()),
            "encoding": hx(alone.encode()),
        },
    });

    // ZIP-215's own edge cases: every pair of small-order encodings
    // (canonical and non-canonical) for A and R with S = 0. ZIP-215 accepts
    // them all. Every one has a key of small order, which signs nothing
    // here, so every one is refused.
    let encodings: Vec<[u8; 32]> = EIGHT_TORSION
        .iter()
        .map(|p| p.compress().to_bytes())
        .chain(low_order_non_canonical_encodings())
        .collect();
    assert_eq!(encodings.len(), 14);
    let mut zip215 = Vec::new();
    for a_bytes in &encodings {
        for r_bytes in &encodings {
            let mut sig = [0u8; 64];
            sig[..32].copy_from_slice(r_bytes);
            let zebra = ed25519_zebra::VerificationKey::try_from(*a_bytes).unwrap();
            let plain = zebra.verify(&ed25519_zebra::Signature::from(sig), b"Zcash");
            assert!(plain.is_ok(), "ZIP-215 alone accepts it");
            assert!(crate::sign::is_small_order(a_bytes));
            let valid = verify(a_bytes, b"Zcash", &sig).is_ok();
            assert!(!valid, "a key of small order signs nothing");
            zip215.push(json!({ "public_key": hx(a_bytes), "message": hx(b"Zcash"), "signature": hx(sig), "valid": valid, "zip215_alone": true }));
        }
    }
    // What is left of ZIP-215 once such keys are refused, made by the
    // holder of an ordinary key. Stricter rules refuse each of these.
    let seed = fixed32("ed25519 1");
    let holder = SigningKey::from_seed(&seed);
    let secret = {
        let h = Sha512::digest(seed);
        let mut a = [0u8; 32];
        a.copy_from_slice(&h[..32]);
        a[0] &= 248;
        a[31] &= 127;
        a[31] |= 64;
        Scalar::from_bytes_mod_order(a)
    };
    let challenge = |r: &[u8; 32], a: &[u8; 32], m: &[u8]| {
        let mut h = Sha512::new();
        h.update(r);
        h.update(a);
        h.update(m);
        let mut wide = [0u8; 64];
        wide.copy_from_slice(&h.finalize());
        Scalar::from_bytes_mod_order_wide(&wide)
    };
    // R of small order, in each of its encodings: eight times R is
    // nothing, so S = k a satisfies the cofactored equation.
    for r_bytes in &encodings {
        let a_bytes = holder.public_key();
        let s = challenge(r_bytes, &a_bytes, b"Zcash") * secret;
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(r_bytes);
        sig[32..].copy_from_slice(s.as_bytes());
        assert!(verify(&a_bytes, b"Zcash", &sig).is_ok());
        zip215.push(json!({ "public_key": hx(a_bytes), "message": hx(b"Zcash"), "signature": hx(sig), "valid": true, "note": "R of small order, under a key that is not" }));
    }
    // A key with a part of small order added to it: not of small order
    // itself, and the equation without the cofactor would fail.
    for torsion in EIGHT_TORSION.iter().skip(1) {
        let a_point = EdwardsPoint::mul_base(&secret) + torsion;
        let a_bytes = a_point.compress().to_bytes();
        assert!(!crate::sign::is_small_order(&a_bytes));
        let r = Scalar::from_bytes_mod_order(fixed32("ed25519 mixed-order nonce"));
        let r_bytes = EdwardsPoint::mul_base(&r).compress().to_bytes();
        let s = r + challenge(&r_bytes, &a_bytes, b"Zcash") * secret;
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&r_bytes);
        sig[32..].copy_from_slice(s.as_bytes());
        assert!(verify(&a_bytes, b"Zcash", &sig).is_ok());
        zip215.push(json!({ "public_key": hx(a_bytes), "message": hx(b"Zcash"), "signature": hx(sig), "valid": true, "note": "a key of mixed order" }));
    }
    // An R with a part of small order added to it, under an ordinary key:
    // eight times R is eight times the honest R, so the cofactored
    // equation holds, and the equation without the cofactor fails.
    for torsion in EIGHT_TORSION.iter().skip(1) {
        let a_bytes = holder.public_key();
        let r = Scalar::from_bytes_mod_order(fixed32("ed25519 mixed-order nonce"));
        let r_point = EdwardsPoint::mul_base(&r) + torsion;
        assert!(!r_point.is_small_order() && !r_point.is_torsion_free());
        let r_bytes = r_point.compress().to_bytes();
        let s = r + challenge(&r_bytes, &a_bytes, b"Zcash") * secret;
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&r_bytes);
        sig[32..].copy_from_slice(s.as_bytes());
        assert!(verify(&a_bytes, b"Zcash", &sig).is_ok());
        let a_point = EdwardsPoint::mul_base(&secret);
        let k = challenge(&r_bytes, &a_bytes, b"Zcash");
        let strict = EdwardsPoint::mul_base(&s) == r_point + k * a_point;
        assert!(!strict, "only the cofactored equation accepts it");
        zip215.push(json!({ "public_key": hx(a_bytes), "message": hx(b"Zcash"), "signature": hx(sig), "valid": true, "note": "R with a part of small order, under a key that is not of small order" }));
    }
    // Invalid: S not reduced (S = l), and S + l for a real signature.
    let l: [u8; 32] =
        hex::decode("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")
            .unwrap()
            .try_into()
            .unwrap();
    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&encodings[0]);
    sig[32..].copy_from_slice(&l);
    assert!(verify(&encodings[0], b"Zcash", &sig).is_err());
    zip215.push(json!({ "public_key": hx(encodings[0]), "message": hx(b"Zcash"), "signature": hx(sig), "valid": false, "note": "S = l (not canonical)" }));
    let sk = SigningKey::from_seed(&fixed32("ed25519 1"));
    let mut sig = sk.sign(b"m");
    let mut carry = 0u16;
    for i in 0..32 {
        let v = u16::from(sig[32 + i]) + u16::from(l[i]) + carry;
        sig[32 + i] = v as u8;
        carry = v >> 8;
    }
    assert!(verify(&sk.public_key(), b"m", &sig).is_err());
    zip215.push(json!({ "public_key": hx(sk.public_key()), "message": hx(b"m"), "signature": hx(sig), "valid": false, "note": "S + l of a valid signature" }));
    // Invalid: A does not decode to a curve point.
    let bad_a = {
        let mut x = [0u8; 32];
        x[0] = 2;
        assert!(CompressedEdwardsY(x).decompress().is_none());
        x
    };
    let sig = sk.sign(b"m");
    assert!(verify(&bad_a, b"m", &sig).is_err());
    zip215.push(json!({ "public_key": hx(bad_a), "message": hx(b"m"), "signature": hx(sig), "valid": false, "note": "A is not a point" }));

    check_or_write(
        "ed25519.json",
        json!({
            "description": "Ed25519 (RFC 8032) signing and ZIP-215 verification with its one departure (crypto.md#signature-verification). 'zip215' cases MUST verify exactly as 'valid' says. The first 196 are ZIP-215's own edge cases: every pair of small-order encodings (the eight canonical torsion points and six non-canonical encodings) for A and R with S = 0, message 'Zcash'. ZIP-215 alone accepts them all; each has a key of small order, which signs nothing, so each is refused. The next 14 have R of small order under an ordinary key, in each of its encodings, six of them not canonical; the 7 after them a key of mixed order; and the 7 after those an R with a part of small order under an ordinary key, which only the cofactored equation accepts: all valid, and refused by stricter rules. 'signed_object' shows encoding.md#signed-objects: id = BLAKE3 of the encoding of {1: body, 2: keys}, each signature over \"cardinal sig 1\" || id, sorted by key; the same body signed by one key alone has another id.",
            "signing": signing,
            "signed_object": signed_object,
            "zip215": zip215,
        }),
    );
}

#[test]
fn cpace_vectors() {
    let mut cases = Vec::new();
    for (label, prs, ci, sid, ada, adb) in [
        (
            "pairing shape",
            b"amber harbor quiet".to_vec(),
            Vec::new(),
            hash(b"example session").to_vec(),
            Vec::new(),
            Vec::new(),
        ),
        (
            "with ci and ad",
            b"Password".to_vec(),
            b"channel".to_vec(),
            fixed("cpace sid", 16),
            b"ADa".to_vec(),
            b"ADb".to_vec(),
        ),
    ] {
        let mut ya = fixed32(&format!("{label} ya"));
        ya[31] &= 0x0f;
        let mut yb = fixed32(&format!("{label} yb"));
        yb[31] &= 0x0f;
        let a = Cpace::start_deterministic(Role::Initiator, &prs, &ci, &sid, &ada, &ya);
        let b = Cpace::start_deterministic(Role::Responder, &prs, &ci, &sid, &adb, &yb);
        let (sa, sb) = (*a.share(), *b.share());
        let isk = a.finish(&sb, &adb).unwrap();
        assert_eq!(isk.as_bytes(), b.finish(&sa, &ada).unwrap().as_bytes());
        cases.push(json!({
            "name": label,
            "prs": hx(&prs), "ci": hx(&ci), "sid": hx(&sid), "ada": hx(&ada), "adb": hx(&adb),
            "ya": hx(ya), "yb": hx(yb),
            "Ya": hx(sa), "Yb": hx(sb),
            "isk_ir": hx(isk.as_bytes()),
            "pairing_key_K": hx(&isk.key32()[..]),
        }));
    }
    // Refused by either side: a share that decodes to the identity, or to
    // nothing.
    let mut refused = Vec::new();
    for (note, share) in [
        ("the identity", [0u8; 32]),
        (
            "no canonical encoding: the field's prime, which is 0 again",
            {
                let mut p = [0xff; 32];
                p[0] = 0xed;
                p[31] = 0x7f;
                p
            },
        ),
        ("no encoding: a negative field element", {
            let mut p = [0; 32];
            p[0] = 1;
            p
        }),
    ] {
        for role in [Role::Initiator, Role::Responder] {
            let mut y = fixed32("pairing shape ya");
            y[31] &= 0x0f;
            let run = Cpace::start_deterministic(role, b"amber harbor quiet", b"", b"", b"", &y);
            assert!(run.finish(&share, b"").is_err(), "{note}");
        }
        refused.push(json!({ "share": hx(share), "valid": false, "note": note }));
    }
    check_or_write(
        "cpace.json",
        json!({
            "description": "CPace over Ristretto255 with SHA-512, initiator-responder mode (transcript_ir), per draft-irtf-cfrg-cpace-21 (whose appendix B.3 vectors this implementation also passes). Scalars are little-endian. pairing_key_K is the first 32 bytes of ISK, the reading of contact.md's K recorded in DEVIATIONS.md. A peer's share under 'refused' MUST end the run, on either side.",
            "cases": cases,
            "refused": refused,
        }),
    );
}

#[test]
fn bip39_vectors() {
    let mut cases = Vec::new();
    for entropy in [[0u8; 32], [0xffu8; 32], fixed32("bip39 entropy")] {
        let p = RecoveryPhrase::from_entropy(&entropy);
        let words = entropy_to_words(&entropy).join(" ");
        assert_eq!(*p.to_words(), words);
        let recovery = p.recovery_key_pair();
        cases.push(json!({
            "entropy": hx(entropy),
            "phrase": words,
            "root_material": hx(&p.root_material()[..]),
            "root_public_key": hx(p.root_signing_key().public_key()),
            "root_fingerprint": hx(p.root_signing_key().fingerprint()),
            "recovery_seed": hx(&p.recovery_seed()[..]),
            "recovery_public_key_fingerprint": hx(recovery.public_key().fingerprint()),
        }));
    }
    check_or_write(
        "bip39.json",
        json!({
            "description": "Recovery phrase (identity.md#recovery-phrase): 256 bits of entropy as 24 BIP-39 English words with BIP-39's checksum; no PBKDF2. root_material = 80 bytes of derive(\"root key\", entropy): SK.seed, SK.prf and PK.seed of slh_keygen_internal (16 bytes each), then the RFC 8032 secret of the root's Ed25519 half (algorithms/root-1.md). root_public_key is the SLH-DSA-SHAKE-128s public key then the Ed25519 public key; root_fingerprint = BLAKE3(BLAKE3(\"cardinal draft algorithm: root 1\") || root_public_key). recovery_seed = derive(\"recovery key\", entropy) seeds the recovery hybrid key pair (see hybrid.json).",
            "cases": cases,
        }),
    );
}
