//! Generates and checks `vectors/link.json`: handshakes with fixed
//! randomness, a data packet and a rekey.
//!
//! Run `CARDINAL2_WRITE_VECTORS=1 cargo test -p cardinal-link vectors` to
//! rewrite the file after an intentional change.

use cardinal_crypto::kem::KemSecretKey;
use cardinal_crypto::{HybridKeyPair, KemPublicKey};
use serde_json::{json, Value as Json};

use crate::frame::{encode_frames, AckRange, DeviceClaim, Frame};
use crate::handshake::{
    finish_initiation, initiate, receive_initiation, rekey, respond, restore_binding, secret_hint,
    with_a_zero_ephemeral, HandshakeError, InitiationParams,
};
use crate::keys::DirKey;
use crate::packet::{self, init, resp};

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

fn hx(b: impl AsRef<[u8]>) -> String {
    hex::encode(b)
}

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

struct Case {
    name: &'static str,
    secret: Option<Vec<u8>>,
    initiation_kem: bool,
    response_kem: bool,
}

fn handshake_case(c: &Case) -> Json {
    let i = HybridKeyPair::from_seed(&fixed32("link initiator static seed"));
    let r = HybridKeyPair::from_seed(&fixed32("link responder static seed"));
    let e = fixed32("link initiator ephemeral");
    let f = fixed32("link responder ephemeral");
    let m1 = fixed32("link initiation encapsulation m");
    let m2 = fixed32("link response encapsulation m");
    let random_hint: [u8; 3] = fixed("link random hint", 3).try_into().unwrap();
    let counter = 1_767_225_600_000u64; // 2026-01-01 in milliseconds.
    let (si, sr) = (0x0102_0304u32, 0x0a0b_0c0du32);
    let p = InitiationParams {
        local: &i,
        remote_x25519: *r.public_key().x25519(),
        remote_kem: c.initiation_kem.then(|| r.public_key().kem()),
        secret: c.secret.as_deref(),
        counter,
        sender_index: si,
    };
    let pending = initiate(&p, &e, random_hint, |k| k.encapsulate_deterministic(&m1)).unwrap();
    let initiation = *pending.packet();
    assert!(packet::check_mac1(
        &initiation,
        init::MAC1,
        &packet::mac1_key(r.public_key().x25519())
    ));
    let secrets: Vec<&[u8]> = c.secret.iter().map(|s| &s[..]).collect();
    let ipub = *i.public_key().x25519();
    let recv = receive_initiation(&r, &initiation, |k| *k == ipub, &secrets, false).unwrap();
    let (rkeys, response) = respond(
        recv,
        c.response_kem.then(|| i.public_key().kem()),
        sr,
        &f,
        |k| k.encapsulate_deterministic(&m2),
    )
    .unwrap();
    let done = finish_initiation(pending, &i, &response[..]).unwrap();
    assert_eq!(done.keys.h, rkeys.h);
    assert_eq!(
        *done.keys.initiator_to_responder,
        *rkeys.initiator_to_responder
    );
    let mut j = json!({
        "name": c.name,
        "counter": counter,
        "initiator_sender_index": si,
        "responder_sender_index": sr,
        "initiator_ephemeral_private": hx(e),
        "responder_ephemeral_private": hx(f),
        "random_hint": hx(random_hint),
        "initiation": hx(initiation),
        "response": hx(&response[..]),
        "h": hx(done.keys.h),
        "ck": hx(*done.keys.ck),
        "initiator_to_responder_key": hx(*done.keys.initiator_to_responder),
        "responder_to_initiator_key": hx(*done.keys.responder_to_initiator),
    });
    // no ML-KEM, no field: the strict form has no nulls
    if c.initiation_kem {
        j["initiation_kem_m"] = Json::from(hx(m1));
    }
    if c.response_kem {
        j["response_kem_m"] = Json::from(hx(m2));
    }
    if let Some(s) = &c.secret {
        j["secret"] = Json::from(hx(s));
        j["secret_hint_unmasked"] = Json::from(hx(secret_hint(s)));
    }
    j
}

/// Initiations a responder MUST answer with silence, good in all but what
/// the note says, from a device the responder knows.
fn refused_initiations() -> Vec<Json> {
    let i = HybridKeyPair::from_seed(&fixed32("link initiator static seed"));
    let r = HybridKeyPair::from_seed(&fixed32("link responder static seed"));
    let e = fixed32("link initiator ephemeral");
    let m = fixed32("link initiation encapsulation m");
    let ipub = *i.public_key().x25519();
    let params = |kem: bool| InitiationParams {
        local: &i,
        remote_x25519: *r.public_key().x25519(),
        remote_kem: kem.then(|| r.public_key().kem()),
        secret: None,
        counter: 1_767_225_600_000,
        sender_index: 0x0102_0304,
    };
    let hint: [u8; 3] = fixed("link random hint", 3).try_into().unwrap();
    let no_kem = initiate(&params(false), &e, hint, |_| unreachable!()).unwrap();
    let refuses = |packet: &[u8; packet::INITIATION_LEN], why: HandshakeError| {
        let key = packet::mac1_key(r.public_key().x25519());
        assert!(packet::check_mac1(packet, init::MAC1, &key));
        let got = receive_initiation(&r, packet, |k| *k == ipub, &[], false);
        assert_eq!(got.err(), Some(why));
    };
    // An all-zero X25519 result is refused here too, but the specification
    // leaves that to each implementation (crypto.md#sealing), so it is no
    // vector.
    let zero = with_a_zero_ephemeral(&params(true), |k| k.encapsulate_deterministic(&m));
    refuses(&zero, HandshakeError::LowOrder);
    refuses(no_kem.packet(), HandshakeError::Rejected);
    vec![json!({
        "initiation": hx(no_kem.packet()),
        "valid": false,
        "note": "no ML-KEM ciphertext and no secret, to a device that is no restore point",
    })]
}

#[test]
fn link_vectors() {
    let i = HybridKeyPair::from_seed(&fixed32("link initiator static seed"));
    let r = HybridKeyPair::from_seed(&fixed32("link responder static seed"));
    let cases = [
        Case {
            name: "known devices, no secret",
            secret: None,
            initiation_kem: true,
            response_kem: true,
        },
        Case {
            name: "secret (a token-derived secret toward a host)",
            secret: Some(fixed("link token secret", 32)),
            initiation_kem: true,
            response_kem: true,
        },
        Case {
            name: "invitation: no ML-KEM key for the responder, initiator unknown to it",
            secret: Some(fixed("link invitation secret", 16)),
            initiation_kem: false,
            response_kem: false,
        },
    ];
    let handshakes: Vec<Json> = cases.iter().map(handshake_case).collect();

    // A first data packet: the initiator's device proof, counter 0, phase 0.
    let k_i2r: [u8; 32] = hex::decode(
        handshakes[0]["initiator_to_responder_key"]
            .as_str()
            .unwrap(),
    )
    .unwrap()
    .try_into()
    .unwrap();
    let h: [u8; 32] = hex::decode(handshakes[0]["h"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let _ = h;
    let identity = fixed32("link identity id");
    let key = fixed32("link device key fingerprint");
    let proof = Frame::DeviceClaim(Some(DeviceClaim { identity, key }));
    let plaintext = encode_frames(&[proof]);
    let mut pkt = vec![0u8; 16];
    pkt.extend_from_slice(&plaintext);
    pkt.extend_from_slice(&[0u8; 16]);
    DirKey::new(&k_i2r, 0).seal(0x0a0b_0c0d, 0, &mut pkt);

    // A rekey: the initiator's ephemeral ML-KEM key from a fixed seed, the
    // responder's encapsulation randomness fixed.
    let ck: [u8; 32] = hex::decode(handshakes[0]["ck"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let kem_seed: [u8; 64] = fixed("link rekey ML-KEM seed", 64).try_into().unwrap();
    let kem = KemSecretKey::from_seed(&kem_seed);
    let pk = kem.public_key().as_bytes().to_vec();
    let m = fixed32("link rekey encapsulation m");
    let (ct, ss) = KemPublicKey::from_bytes(&pk)
        .unwrap()
        .encapsulate_deterministic(&m);
    assert_eq!(*kem.decapsulate(&ct).unwrap(), *ss);
    let (i2r, r2i, ck2) = rekey(&ck, &ss);
    let rekey_frame = encode_frames(&[Frame::Rekey(pk.clone())]);
    let reply_frame = encode_frames(&[Frame::RekeyReply(ct.to_vec())]);

    let _ = resp::MAC1;

    // An ack (D168 #1): counters 1000 down to 991, 987, and 980 down to
    // 979 received. As in QUIC, each length and each gap after the first
    // is written one less than its count, and the first gap is 0.
    let ack = Frame::Ack {
        largest: 1000,
        delay_us: 25,
        ranges: vec![
            AckRange { gap: 0, length: 10 },
            AckRange { gap: 3, length: 1 },
            AckRange { gap: 6, length: 2 },
        ],
    };
    let ack_frame = encode_frames(std::slice::from_ref(&ack));
    assert_eq!(
        crate::frame::decode_frames(&ack_frame).unwrap(),
        vec![ack],
        "the ack reads back"
    );
    let first_gap = cardinal_encoding::Record::new()
        .with(0, 3u64)
        .with(1, 5u64)
        .with(
            3,
            cardinal_encoding::Value::list([cardinal_encoding::Value::from(
                cardinal_encoding::Record::new().with(1, 1u64).with(2, 0u64),
            )]),
        )
        .encode();
    assert!(crate::frame::decode_frames(&first_gap).is_err());

    check_or_write(
        "link.json",
        json!({
            "description": "Link handshake (link.md#handshake) with fixed randomness. Static link keys are HybridKeyPair::from_seed(seed) (crypto.md#hybrid-public-keys). Ephemeral X25519 private keys are given; ML-KEM encapsulations use ML-KEM.Encaps_internal with the given m. Packets are hex. The hint is masked with first3(keyed_hash(ck, \"hint\")) when a secret is used, else the given random bytes. Integers are little-endian. An initiation ends with an encrypted empty payload under the key both static keys make, and mac1 (D336). A handshake that makes no ML-KEM encapsulation has no initiation_kem_m or response_kem_m. An initiation under 'refused' is to the same responder, from the same initiator, whom it knows, and MUST get no answer.",
            "initiator_static_seed": hx(fixed32("link initiator static seed")),
            "responder_static_seed": hx(fixed32("link responder static seed")),
            "initiator_link_key": hx(i.public_key().encode()),
            "responder_link_key": hx(r.public_key().encode()),
            "handshakes": handshakes,
            "refused": refused_initiations(),
            "data_packet": {
                "description": "The initiator's first data packet of the first handshake: one device proof frame, counter 0, phase 0, receiver index = responder's index.",
                "device_signing_seed": hx(fixed32("link device signing seed")),
                "identity": hx(identity),
                "plaintext": hx(&plaintext),
                "packet": hx(&pkt),
            },
            "ack": {
                "description": "An ack frame (link.md#frames, D168): counters 1000 down to 991, 987, and 980 down to 979 received, delay 25 µs. Ranges are listed from the largest counter down; on the wire each length is one less than the counters it acknowledges, and each gap one less than the counters not acknowledged between it and the range before; the first range carries gap 0, and any other first gap is malformed.",
                "largest": 1000,
                "delay_us": 25,
                "acknowledged": [[1000, 991], [987, 987], [980, 979]],
                "ranges_written": [{"gap": 0, "length": 9}, {"gap": 2, "length": 0}, {"gap": 5, "length": 1}],
                "frame": hx(&ack_frame),
                "malformed_first_gap": hx(&first_gap),
            },
            "rekey": {
                "description": "Rekey after the first handshake: ck from it, the initiator's ephemeral ML-KEM key from the given seed (d || z), encapsulation randomness m. New keys = derive(\"rekey\", ck || ss) split 32/32; new ck = first32(derive(\"rekey\", ck || ss || \"ck\")). restore_binding is what a restore prove signs in a session whose mandatory rekey this is (hosts.md#restore, D350): derive(\"restore\", new ck).",
                "ck": hx(ck),
                "kem_seed": hx(kem_seed),
                "encapsulation_m": hx(m),
                "rekey_frame": hx(&rekey_frame),
                "rekey_reply_frame": hx(&reply_frame),
                "shared_secret": hx(*ss),
                "initiator_to_responder_key": hx(*i2r),
                "responder_to_initiator_key": hx(*r2i),
                "new_ck": hx(*ck2),
                "restore_binding": hx(restore_binding(&ck2)),
            },
        }),
    );
}
