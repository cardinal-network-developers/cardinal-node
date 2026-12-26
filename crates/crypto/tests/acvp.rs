//! NIST ACVP vectors for the identity suite's two algorithms, a subset of
//! the ACVP server's own (`tests/acvp/acvp-subset.json`, its `source`
//! says where from): ML-DSA-44 and SLH-DSA-SHAKE-128s key generation from
//! seeds, hedged pure signing with a context and fixed randomness, and
//! verification, failures included. Signing runs the message through
//! `0 || len(ctx) || ctx || M` into the internal functions, exactly as
//! `cardinal_crypto::suite` signs.

use cardinal_crypto::suite::{prefixed, Algorithm, DeviceKey};
use serde_json::Value;

fn vectors() -> Value {
    let text = include_str!("acvp/acvp-subset.json");
    serde_json::from_str(text).expect("json")
}

fn hx(v: &Value, k: &str) -> Vec<u8> {
    hex::decode(v[k].as_str().unwrap_or_else(|| panic!("{k}"))).expect("hex")
}

fn cases<'a>(all: &'a Value, name: &str) -> &'a [Value] {
    let v = all[name].as_array().expect(name);
    assert!(!v.is_empty(), "{name}");
    v
}

#[test]
fn ml_dsa_44_key_generation_from_the_seed() {
    let all = vectors();
    for t in cases(&all, "ml_dsa_44_keygen") {
        let seed: [u8; 32] = hx(t, "seed").try_into().unwrap();
        let k = DeviceKey::from_seed(&seed);
        assert_eq!(k.public_key(), &hx(t, "pk")[..], "tcId {}", t["tcId"]);
        assert_eq!(
            k.fingerprint(),
            Algorithm::MlDsa44.fingerprint(&hx(t, "pk"))
        );
    }
}

#[test]
fn ml_dsa_44_hedged_pure_signing() {
    use ml_dsa::{ExpandedSigningKeyBytes, MlDsa44, B32};
    let all = vectors();
    for t in cases(&all, "ml_dsa_44_siggen_hedged_pure") {
        let sk = ExpandedSigningKeyBytes::<MlDsa44>::try_from(&hx(t, "sk")[..]).unwrap();
        #[allow(deprecated)]
        let sk = ml_dsa::ExpandedSigningKey::<MlDsa44>::from_expanded(&sk);
        let (ctx, msg) = (hx(t, "context"), hx(t, "message"));
        let rnd: [u8; 32] = hx(t, "rnd").try_into().unwrap();
        let sig = sk
            .sign_internal(&[&prefixed(&ctx, &msg)], &B32::from(rnd))
            .encode()
            .to_vec();
        assert_eq!(sig, hx(t, "signature"), "tcId {}", t["tcId"]);
        assert!(Algorithm::MlDsa44
            .verify(&hx(t, "pk"), &ctx, &msg, &sig)
            .is_ok());
    }
}

#[test]
fn ml_dsa_44_verification() {
    let all = vectors();
    for t in cases(&all, "ml_dsa_44_sigver_pure") {
        let ok = Algorithm::MlDsa44
            .verify(
                &hx(t, "pk"),
                &hx(t, "context"),
                &hx(t, "message"),
                &hx(t, "signature"),
            )
            .is_ok();
        assert_eq!(
            ok,
            t["testPassed"].as_bool().unwrap(),
            "tcId {} ({})",
            t["tcId"],
            t["reason"]
        );
    }
}

#[test]
fn slh_dsa_shake_128s_key_generation_from_the_seeds() {
    use slh_dsa::{Shake128s, SigningKey};
    let all = vectors();
    for t in cases(&all, "slh_dsa_shake_128s_keygen") {
        let k = SigningKey::<Shake128s>::slh_keygen_internal(
            &hx(t, "skSeed"),
            &hx(t, "skPrf"),
            &hx(t, "pkSeed"),
        );
        assert_eq!(
            AsRef::<slh_dsa::VerifyingKey<Shake128s>>::as_ref(&k)
                .to_bytes()
                .to_vec(),
            hx(t, "pk"),
            "tcId {}",
            t["tcId"]
        );
        assert_eq!(k.to_bytes().to_vec(), hx(t, "sk"));
    }
}

#[test]
fn slh_dsa_shake_128s_hedged_pure_signing() {
    use slh_dsa::{Shake128s, SigningKey};
    let all = vectors();
    for t in cases(&all, "slh_dsa_shake_128s_siggen_hedged_pure") {
        let sk = hx(t, "sk");
        let k = SigningKey::<Shake128s>::slh_keygen_internal(&sk[..16], &sk[16..32], &sk[32..48]);
        assert_eq!(
            AsRef::<slh_dsa::VerifyingKey<Shake128s>>::as_ref(&k)
                .to_bytes()
                .to_vec(),
            hx(t, "pk")
        );
        let (ctx, msg) = (hx(t, "context"), hx(t, "message"));
        let sig = k.slh_sign_internal(
            &[&prefixed(&ctx, &msg)],
            Some(&hx(t, "additionalRandomness")),
        );
        assert_eq!(
            sig.to_bytes().to_vec(),
            hx(t, "signature"),
            "tcId {}",
            t["tcId"]
        );
    }
}

#[test]
fn slh_dsa_shake_128s_verification() {
    use slh_dsa::{Shake128s, Signature, VerifyingKey};
    let all = vectors();
    for t in cases(&all, "slh_dsa_shake_128s_sigver_pure") {
        let vk = VerifyingKey::<Shake128s>::try_from(&hx(t, "pk")[..]);
        let sig = Signature::<Shake128s>::try_from(&hx(t, "signature")[..]);
        let ok = match (vk, sig) {
            (Ok(vk), Ok(sig)) => vk
                .try_verify_with_context(&hx(t, "message"), &hx(t, "context"), &sig)
                .is_ok(),
            _ => false,
        };
        assert_eq!(
            ok,
            t["testPassed"].as_bool().unwrap(),
            "tcId {} ({})",
            t["tcId"],
            t["reason"]
        );
    }
}
