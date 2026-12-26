//! The base's test vectors (D127, `vectors/` in the specification): an
//! identity entry with its proof of possession, a genesis held unjudged,
//! wraps, a key chain and recovery wraps, guardian commitments and shares,
//! a recovery by guardians (the guardians' personas, a `recover`, its
//! fingerprint, two guardians' acts, the recovery in effect and the guardian
//! key from their shares, an `object`, and the account and relationship
//! nodes),
//! a sealed space entry with its epoch's wraps, a checkpoint with its state
//! blob, a space genesis held
//! unjudged, an invitation and a grant; and every stored format besides
//! (D303), in the modules under `base_vectors/`: the identity ops no entry
//! above holds alone, a succession, and the nodes of the account, the
//! journal, a relationship and a group. The application document waits
//! for the calendar (D123).
//!
//! Each file is computed here in strict JSON, every byte value in hex and
//! each encoding's text rendering beside it, and compared with this
//! repository's copy of the specification's `vectors/` (`vectors/` at the
//! top), which [`the_vectors_are_the_specifications`] checks is identical
//! to the specification checkout's (`$CARDINAL2_CORE/vectors`, or a `core`
//! next to this repository). Each file is then read back: each value by
//! what it says of itself, its label and its text rendering, and by this
//! implementation's own readers, so that a file pins what they take, not
//! only what this build writes.
//!
//! The same copy holds the reference service's own vectors (the encoding,
//! the suite's primitives, derivations, blobs, the link, envelopes, state,
//! sync), written and checked by the tests of each crate; the two tests at
//! the end check that every file is strict and that the copy is the
//! specification's.
//!
//! `CARDINAL2_WRITE_VECTORS=1 cargo test -p cardinald --test base_vectors`
//! writes the files after an intentional change; copy them to the
//! specification's `vectors/` after.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde_json::{json, Value as Json};

use cardinal_blob::{ConvergenceSecret, MemStore, ObjectStore};
use cardinal_contact::{EndpointAddr, Invitation, Through};
use cardinal_crypto::seal::seal_deterministic;
use cardinal_crypto::shamir::{self, Share};
use cardinal_crypto::suite::{Algorithm, IdentitySigner, ADD_KEY_CONTEXT};
use cardinal_crypto::{
    open, DeviceKey, HybridKeyPair, HybridPublicKey, RecoveryPhrase, RootKey, Sealed, SigningKey,
};
use cardinal_encoding::{Record, Value};
use cardinal_identity::entry::{add_key_proof, add_key_proof_message, Wrap};
use cardinal_identity::guardians::{GuardianRecord, RECOVERY_SHARE_CONTEXT};
use cardinal_identity::log::{
    guardian_commitment, KEY_CHAIN_CONTEXT, RECOVERY_WRAP_CONTEXT, WRAP_CONTEXT,
};
use cardinal_identity::testutil::{core_path, skipping};
use cardinal_identity::{
    DeviceKeys, EntryBuilder, IdentityEntry, IdentityLog, IdentityOp, Power, Protocol,
};
use cardinal_link::CarrierKind;
use cardinal_space::entry::{Held as HeldFor, OWNER};
use cardinal_space::epoch::SPACE_KEY_CONTEXT;
use cardinal_space::grant::{Endpoint, Grant, Quota, MAILBOX, RELAY, RENDEZVOUS};
use cardinal_space::{account, relationship};
use cardinal_space::{
    EpochKey, NodeKind, Profile, SealedEntry, Space, SpaceEntryBuilder, SpaceOp, ROOT,
};

// ---- inputs ---------------------------------------------------------------

/// `BLAKE3("cardinal test vector " || label)`, extended to `n` bytes: the
/// inputs of every vector, as in the reference service's own `vectors/`.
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

fn context(prefix: &[u8], binding: &[u8]) -> Vec<u8> {
    [prefix, binding].concat()
}

/// One sealing, with its randomness drawn from `label`: the ephemeral
/// X25519 private key from `label || " ephemeral"`, ML-KEM's `m` from
/// `label || " m"`.
struct Sealing {
    label: String,
    recipient: HybridPublicKey,
    context: Vec<u8>,
    context_shown: String,
    plaintext: Vec<u8>,
    sealed: Sealed,
}

fn seal_as(
    label: &str,
    recipient: &HybridPublicKey,
    plaintext: &[u8],
    prefix: &[u8],
    binding: &[u8],
) -> Sealing {
    let ctx = context(prefix, binding);
    let sealed = seal_deterministic(
        recipient,
        plaintext,
        &ctx,
        &fixed32(&format!("{label} ephemeral")),
        &fixed32(&format!("{label} m")),
    );
    Sealing {
        label: label.to_owned(),
        recipient: recipient.clone(),
        context_shown: format!(
            "\"{}\" || h'{}'",
            String::from_utf8_lossy(prefix),
            hex::encode(binding)
        ),
        context: ctx,
        plaintext: plaintext.to_vec(),
        sealed,
    }
}

// ---- the files ------------------------------------------------------------

/// A vector file being written: strict JSON (`vectors/README.md` in the
/// specification). Every byte value is a lowercase hex string; a value
/// that is an encoding has its text rendering beside it, for people, in
/// `text`; an input drawn from a label names it in `label`; a value that is
/// text and no bytes is given in `string`. What is checked is the hex.
struct Doc {
    name: &'static str,
    title: String,
    description: String,
    sections: Vec<Json>,
}

impl Doc {
    fn new(name: &'static str, title: &str, description: &str) -> Doc {
        Doc {
            name,
            title: title.to_owned(),
            description: description.to_owned(),
            sections: Vec::new(),
        }
    }

    fn heading(&mut self, h: &str, text: &str) {
        let mut sec = json!({ "heading": h, "values": [] });
        if !text.is_empty() {
            sec["text"] = json!(text);
        }
        self.sections.push(sec);
    }

    fn push(&mut self, v: Json) {
        let sec = self
            .sections
            .last_mut()
            .expect("a value belongs to a section: call heading first");
        sec["values"].as_array_mut().unwrap().push(v);
    }

    /// A value: the hex of its encoding, and its text rendering.
    fn value(&mut self, name: &str, what: &str, v: &Value) {
        self.push(json!({
            "name": name,
            "what": what,
            "text": v.to_string(),
            "hex": hex::encode(v.encode()),
        }));
    }

    fn record(&mut self, name: &str, what: &str, r: &Record) {
        self.value(name, what, &Value::Record(r.clone()));
    }

    /// Bytes that are no encoding of a value, as hex.
    fn hex(&mut self, name: &str, what: &str, b: &[u8]) {
        self.push(json!({ "name": name, "what": what, "hex": hex::encode(b) }));
    }

    /// Bytes a device MUST refuse: a signature, or an encoding of what
    /// `what` says.
    fn refused(&mut self, name: &str, what: &str, b: &[u8]) {
        self.push(json!({
            "name": name,
            "what": what,
            "hex": hex::encode(b),
            "valid": false,
        }));
    }

    /// An input: the first `b.len()` bytes of `fixed(label)`.
    fn input(&mut self, name: &str, what: &str, label: &str, b: &[u8]) {
        assert_eq!(b, &fixed(label, b.len())[..], "{label}");
        self.push(json!({
            "name": name,
            "what": what,
            "label": label,
            "hex": hex::encode(b),
        }));
    }

    /// Text, as it is: no byte value.
    fn text(&mut self, name: &str, what: &str, t: &str) {
        self.push(json!({ "name": name, "what": what, "string": t }));
    }

    fn sealing(&mut self, s: &Sealing) {
        let l = &s.label;
        self.hex(
            &format!("{l}: recipient fingerprint"),
            "`BLAKE3` of the recipient's hybrid public key",
            &s.recipient.fingerprint(),
        );
        self.push(json!({
            "name": format!("{l}: context"),
            "what": format!("the context, {}", s.context_shown),
            "hex": hex::encode(&s.context),
        }));
        self.hex(&format!("{l}: plaintext"), "what is sealed", &s.plaintext);
        self.input(
            &format!("{l}: ephemeral private key"),
            "the ephemeral X25519 private key",
            &format!("{l} ephemeral"),
            &fixed32(&format!("{l} ephemeral")),
        );
        self.input(
            &format!("{l}: ML-KEM m"),
            "the randomness of `ML-KEM.Encaps`",
            &format!("{l} m"),
            &fixed32(&format!("{l} m")),
        );
        self.record(
            &format!("{l}: sealed"),
            "the sealed record `{1: E, 2: ct, 3: c}`",
            &s.sealed.to_record(),
        );
    }

    fn to_json(&self) -> Json {
        json!({
            "title": self.title,
            "status": STATUS,
            "description": self.description,
            "sections": self.sections,
        })
    }

    /// Compares the file with this repository's copy of the
    /// specification's `vectors/`, or writes it there, and returns it as
    /// read back from the file.
    fn check(self) -> Vectors {
        let text = serde_json::to_string_pretty(&self.to_json()).unwrap() + "\n";
        let path = vectors_dir().join(self.name);
        if std::env::var_os("CARDINAL2_WRITE_VECTORS").is_some() {
            std::fs::write(&path, &text).unwrap();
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
        Vectors::read(&path)
    }
}

const STATUS: &str = "Draft. Computed by the reference service, node branch `fresh-start`, \
    and checked there by its own readers (`crates/cardinald/tests/base_vectors.rs`); not yet \
    checked by a second implementation. See README.md for how the inputs are made.";

/// This repository's copy of the specification's `vectors/`: the node's own
/// vectors and the base's, kept identical to the specification's by
/// [`the_vectors_are_the_specifications`].
fn vectors_dir() -> PathBuf {
    std::env::var_os("CARDINAL2_VECTORS")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors"))
}

/// A vector file read back: each value checked by what it says of itself
/// (its label, its text rendering), then found by section and name.
struct Vectors {
    file: String,
    json: Json,
}

impl Vectors {
    fn read(path: &Path) -> Vectors {
        let file = path.display().to_string();
        let json: Json = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        strict(&file, &json, "");
        for sec in json["sections"].as_array().unwrap() {
            for v in sec["values"].as_array().unwrap() {
                let name = v["name"].as_str().unwrap();
                if let Some(s) = v.get("string") {
                    assert!(s.is_string() && v.get("hex").is_none(), "{file}: {name}");
                    continue;
                }
                let bytes = hex::decode(v["hex"].as_str().unwrap()).unwrap();
                if let Some(label) = v.get("label") {
                    assert_eq!(
                        bytes,
                        fixed(label.as_str().unwrap(), bytes.len()),
                        "{file}: {name}"
                    );
                }
                if let Some(text) = v.get("text") {
                    let value = cardinal_encoding::decode(&bytes)
                        .unwrap_or_else(|e| panic!("{file}: {name}: {e:?}"));
                    assert_eq!(value.encode(), bytes, "{file}: {name}");
                    assert_eq!(value.to_string(), text.as_str().unwrap(), "{file}: {name}");
                }
            }
        }
        Vectors { file, json }
    }

    fn get(&self, heading: &str, name: &str) -> &Json {
        let sec = self.json["sections"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["heading"] == heading)
            .unwrap_or_else(|| panic!("{}: no section {heading}", self.file));
        sec["values"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["name"] == name)
            .unwrap_or_else(|| panic!("{}: no {name} under {heading}", self.file))
    }

    /// The bytes of a value.
    fn bytes(&self, heading: &str, name: &str) -> Vec<u8> {
        hex::decode(self.get(heading, name)["hex"].as_str().unwrap()).unwrap()
    }

    /// Every value of a section that MUST be refused.
    fn refused(&self, heading: &str) -> Vec<(String, Vec<u8>)> {
        let sections = self.json["sections"].as_array().unwrap();
        let sec = sections.iter().find(|s| s["heading"] == heading).unwrap();
        let values = sec["values"].as_array().unwrap().iter();
        values
            .filter(|v| v.get("valid") == Some(&json!(false)))
            .map(|v| {
                let name = v["name"].as_str().unwrap();
                (name.to_owned(), self.bytes(heading, name))
            })
            .collect()
    }

    fn b32(&self, heading: &str, name: &str) -> [u8; 32] {
        self.bytes(heading, name).try_into().unwrap()
    }

    fn string(&self, heading: &str, name: &str) -> &str {
        self.get(heading, name)["string"].as_str().unwrap()
    }
}

/// The keys a vector file's string may be under without being hex: text
/// for people, and texts that are inputs as texts. `check` is an integer
/// that may be above 2^53, so a decimal string.
const TEXT_KEYS: &[&str] = &[
    "title",
    "status",
    "description",
    "heading",
    "text",
    "name",
    "what",
    "string",
    "label",
    "note",
    "phrase",
    "purpose",
    "context",
    "error",
];

/// The strict form (`vectors/README.md`): no floats, no nulls, no integer
/// above 2^53 written as a number, and every string a lowercase hex byte
/// string but under a key of [`TEXT_KEYS`], or `check`, a decimal integer.
fn strict(file: &str, v: &Json, key: &str) {
    match v {
        Json::Null => panic!("{file}: {key}: null"),
        Json::Bool(_) => {}
        Json::Number(n) => {
            let ok = n.as_u64().is_some_and(|n| n <= 1 << 53);
            assert!(ok, "{file}: {key}: {n} is no integer up to 2^53");
        }
        Json::String(s) => {
            if key == "check" {
                assert!(
                    s.parse::<u64>().is_ok_and(|n| n.to_string() == *s),
                    "{file}: {key}: {s:?} is no decimal integer"
                );
            } else if !TEXT_KEYS.contains(&key) && !key.ends_with("_text") {
                let hex = s.len() % 2 == 0
                    && s.bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
                assert!(hex, "{file}: {key}: {s:?} is no lowercase hex");
            }
        }
        Json::Array(a) => a.iter().for_each(|x| strict(file, x, key)),
        Json::Object(o) => o.iter().for_each(|(k, x)| strict(file, x, k)),
    }
}

/// Every vector file here is in the strict form.
#[test]
fn every_vector_file_is_strict_json() {
    let mut n = 0;
    for f in std::fs::read_dir(vectors_dir()).unwrap() {
        let path = f.unwrap().path();
        if path.extension().is_some_and(|e| e == "json") {
            let text = std::fs::read_to_string(&path).unwrap();
            let json: Json = serde_json::from_str(&text).unwrap();
            strict(&path.display().to_string(), &json, "");
            n += 1;
        }
    }
    assert!(n > 0);
}

/// This repository's `vectors/` is a copy of the specification's: each JSON
/// file in one is in the other, byte for byte. The specification checkout
/// is `$CARDINAL2_CORE`, or a `core` beside this repository; without one the
/// test says so and passes (fails, in the release tier).
#[test]
fn the_vectors_are_the_specifications() {
    let Some(core) = core_path("vectors") else {
        skipping("no specification checkout with `vectors/` (CARDINAL2_CORE)");
        return;
    };
    let json_files = |dir: &Path| -> std::collections::BTreeSet<String> {
        std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|f| {
                let name = f.unwrap().file_name().into_string().unwrap();
                name.ends_with(".json").then_some(name)
            })
            .collect()
    };
    let here = json_files(&vectors_dir());
    let there = json_files(&core);
    assert_eq!(
        here,
        there,
        "the vector files of {} and {} differ",
        vectors_dir().display(),
        core.display()
    );
    for name in &here {
        let a = std::fs::read(vectors_dir().join(name)).unwrap();
        let b = std::fs::read(core.join(name)).unwrap();
        assert!(
            a == b,
            "{name} differs between {} and {}: copy one to the other",
            vectors_dir().display(),
            core.display()
        );
    }
}

// ---- the identity ---------------------------------------------------------

/// A key that signs with its randomness fixed by a label, through the
/// internal functions (D195): `rnd` of `ML-DSA.Sign_internal`, or
/// `opt_rand` of `slh_sign_internal`, is `fixed(label)`, 32 or 16 bytes.
/// So a vector's signature is what any implementation makes from the same
/// inputs.
struct Fixed<'a, K>(&'a K, &'a str);

impl IdentitySigner for Fixed<'_, DeviceKey> {
    fn fingerprint(&self) -> [u8; 32] {
        self.0.fingerprint()
    }
    fn algorithm(&self) -> Algorithm {
        Algorithm::MlDsa44
    }
    fn public_bytes(&self) -> &[u8] {
        self.0.public_key()
    }
    fn sign_ctx(&self, ctx: &[u8], msg: &[u8]) -> Result<Vec<u8>, cardinal_crypto::Error> {
        self.0.sign_fixed(ctx, msg, &fixed32(self.1))
    }
}

impl IdentitySigner for Fixed<'_, RootKey> {
    fn fingerprint(&self) -> [u8; 32] {
        self.0.fingerprint()
    }
    fn algorithm(&self) -> Algorithm {
        Algorithm::Root1
    }
    fn public_bytes(&self) -> &[u8] {
        self.0.public_key()
    }
    fn sign_ctx(&self, ctx: &[u8], msg: &[u8]) -> Result<Vec<u8>, cardinal_crypto::Error> {
        let rand: [u8; 16] = fixed(self.1, 16).try_into().unwrap();
        self.0.sign_fixed(ctx, msg, &rand)
    }
}

const GENESIS_RAND: &str = "identity genesis signature";
const ADMIN_PROOF_RND: &str = "identity admin device proof";
const PHONE_PROOF_RND: &str = "identity phone proof";
const ADDED_RND: &str = "identity added signature";
const ROTATED_RND: &str = "identity rotated signature";
/// The SLH-DSA half of a root's signature.
const SLH_LEN: usize = 7856;
const LISTED_RND: &str = "identity space key listing signature";
const ADMIN_LISTED_RND: &str = "identity admin space key listing signature";

/// The identity every vector belongs to: its phrase, devices, encryption
/// keys, and the entries of its log, each read back by an `IdentityLog`.
struct Ana {
    phrase: RecoveryPhrase,
    root: RootKey,
    recovery: HybridKeyPair,
    admin: DeviceKeys,
    phone: DeviceKeys,
    enc1: HybridKeyPair,
    enc2: HybridKeyPair,
    genesis: IdentityEntry,
    added: IdentityEntry,
    rotated: IdentityEntry,
    /// The admin device's listing of its space key of space suite 1.
    listed: IdentityEntry,
    log: IdentityLog,
    proof_genesis: (Vec<u8>, Vec<u8>),
    proof_added: (Vec<u8>, Vec<u8>),
    seals: Vec<Sealing>,
}

/// A device's keys from a label: its ML-DSA-44 key from the seed `ξ =
/// fixed(label)`, its space key of space suite 1 from the Ed25519 seed
/// `fixed(label || " space")`, its link key from `fixed(label || " link")`.
fn device(label: &str) -> DeviceKeys {
    DeviceKeys {
        signing: DeviceKey::from_seed(&fixed32(label)),
        space: SigningKey::from_seed(&fixed32(&format!("{label} space"))),
        link: HybridKeyPair::from_seed(&fixed32(&format!("{label} link"))),
    }
}

fn ana() -> Ana {
    let phrase = RecoveryPhrase::from_entropy(&fixed32("identity phrase"));
    let root = phrase.root_signing_key();
    let recovery = phrase.recovery_key_pair();
    let admin = device("identity admin device");
    let phone = device("identity phone");
    let enc1 = HybridKeyPair::from_seed(&fixed32("identity encryption key 1"));
    let enc2 = HybridKeyPair::from_seed(&fixed32("identity encryption key 2"));
    let mut seals = Vec::new();

    // The genesis, as the reference service writes one: the root, the
    // first admin device with its proof, a policy naming no guardians, and
    // the encryption key wrapped to the device and to the phrase. In the
    // genesis the root key's fingerprint is the binding.
    let binding = root.fingerprint();
    let link = admin.link.public_key();
    let message = add_key_proof_message(&binding, &admin.key(), 2, Some(link));
    let proof = add_key_proof(
        &Fixed(&admin.signing, ADMIN_PROOF_RND),
        &binding,
        Power::Admin,
        Some(link),
    )
    .unwrap();
    let secret1 = enc1.secret_bytes();
    let wrap = seal_as("genesis wrap", link, &secret1[..], WRAP_CONTEXT, &binding);
    let rwrap = seal_as(
        "genesis recovery wrap",
        recovery.public_key(),
        &secret1[..],
        RECOVERY_WRAP_CONTEXT,
        &binding,
    );
    let genesis = EntryBuilder::genesis(Protocol::draft())
        .op(IdentityOp::add_key(
            root.public_key(),
            Algorithm::Root1,
            Power::Root,
            None,
            None,
            Some(recovery.public_key()),
        ))
        .op(IdentityOp::add_key(
            admin.signing.public_key(),
            Algorithm::MlDsa44,
            Power::Admin,
            Some(link),
            Some(proof.clone()),
            None,
        ))
        .op(IdentityOp::set_recovery_unguarded(None, None))
        .op(IdentityOp::set_encryption_key(
            enc1.public_key(),
            &[Wrap {
                target: admin.key(),
                fingerprint: enc1.public_key().fingerprint(),
                sealed: wrap.sealed.clone(),
            }],
            std::slice::from_ref(&rwrap.sealed),
            &[],
        ))
        .sign(&Fixed(&root, GENESIS_RAND))
        .unwrap();
    seals.push(wrap);
    seals.push(rwrap);
    let id = genesis.id();

    // A phone added at device power by the admin device, with its proof,
    // bound to the identity id, and a wrap of the encryption key for it.
    let phone_link = phone.link.public_key();
    let phone_message = add_key_proof_message(&id, &phone.key(), 1, Some(phone_link));
    let phone_proof = add_key_proof(
        &Fixed(&phone.signing, PHONE_PROOF_RND),
        &id,
        Power::Device,
        Some(phone_link),
    )
    .unwrap();
    let phone_wrap = seal_as(
        "phone wrap",
        phone.link.public_key(),
        &secret1[..],
        WRAP_CONTEXT,
        &id,
    );
    let added = EntryBuilder::new(id, &[id])
        .op(IdentityOp::add_key(
            phone.signing.public_key(),
            Algorithm::MlDsa44,
            Power::Device,
            Some(phone_link),
            Some(phone_proof.clone()),
            None,
        ))
        .op(IdentityOp::wrap(&[Wrap {
            target: phone.key(),
            fingerprint: enc1.public_key().fingerprint(),
            sealed: phone_wrap.sealed.clone(),
        }]))
        .sign(&Fixed(&admin.signing, ADDED_RND))
        .unwrap();
    seals.push(phone_wrap);

    // A new encryption key: wraps to both devices, a recovery wrap to the
    // phrase's recovery key, and a key chain sealing the first key to the
    // new one.
    let secret2 = enc2.secret_bytes();
    let w_admin = seal_as(
        "rotation wrap admin",
        admin.link.public_key(),
        &secret2[..],
        WRAP_CONTEXT,
        &id,
    );
    let w_phone = seal_as(
        "rotation wrap phone",
        phone.link.public_key(),
        &secret2[..],
        WRAP_CONTEXT,
        &id,
    );
    let r2 = seal_as(
        "rotation recovery wrap",
        recovery.public_key(),
        &secret2[..],
        RECOVERY_WRAP_CONTEXT,
        &id,
    );
    let chain = seal_as(
        "key chain",
        enc2.public_key(),
        &secret1[..],
        KEY_CHAIN_CONTEXT,
        &id,
    );
    let mut wraps = vec![
        Wrap {
            target: admin.key(),
            fingerprint: enc2.public_key().fingerprint(),
            sealed: w_admin.sealed.clone(),
        },
        Wrap {
            target: phone.key(),
            fingerprint: enc2.public_key().fingerprint(),
            sealed: w_phone.sealed.clone(),
        },
    ];
    wraps.sort_by_key(|w| w.target);
    let rotated = EntryBuilder::new(id, &[added.id()])
        .op(IdentityOp::set_encryption_key(
            enc2.public_key(),
            &wraps,
            std::slice::from_ref(&r2.sealed),
            std::slice::from_ref(&chain.sealed),
        ))
        .sign(&Fixed(&admin.signing, ROTATED_RND))
        .unwrap();
    seals.extend([w_admin, w_phone, r2, chain]);

    // The admin device lists its space key of space suite 1, alone in an
    // entry it signs (D187): its entries in the space vectors are signed
    // by it.
    let listed = EntryBuilder::new(id, &[rotated.id()])
        .op(admin.space_key_op())
        .sign(&Fixed(&admin.signing, ADMIN_LISTED_RND))
        .unwrap();

    // Read back as any device reads them.
    let mut log =
        IdentityLog::from_genesis(IdentityEntry::decode(&genesis.encode()).unwrap()).unwrap();
    for e in [&added, &rotated, &listed] {
        log.insert_bytes(&e.encode()).unwrap();
    }
    Ana {
        phrase,
        root,
        recovery,
        admin,
        phone,
        enc1,
        enc2,
        genesis,
        added,
        rotated,
        listed,
        log,
        proof_genesis: (message, proof),
        proof_added: (phone_message, phone_proof),
        seals,
    }
}

fn hybrid(k: &HybridPublicKey) -> Value {
    Value::Record(k.to_record())
}

#[test]
fn identity_entries() {
    let a = ana();
    let st = a.log.state();
    // what the readers make of them
    assert_eq!(st.unknown_base, None);
    for e in [&a.genesis, &a.added, &a.rotated, &a.listed] {
        assert!(st.is_valid(&e.id()), "entry {}", hex::encode(e.id()));
    }
    assert_eq!(st.power(&a.root.fingerprint()), Some(Power::Root));
    assert_eq!(st.power(&a.admin.key()), Some(Power::Admin));
    assert_eq!(st.power(&a.phone.key()), Some(Power::Device));
    let current = st.encryption_key.as_ref().unwrap();
    assert_eq!(&current.public, a.enc2.public_key());
    let opened = a.log.open_encryption_key(&a.phone).unwrap();
    assert_eq!(opened.public_key(), a.enc2.public_key());
    let chain = a.log.key_chain(opened);
    assert_eq!(chain.len(), 2);
    assert_eq!(chain[1].public_key(), a.enc1.public_key());
    let by_phrase = a.log.open_with_phrase(&a.phrase).unwrap();
    assert_eq!(by_phrase.public_key(), a.enc2.public_key());
    // the proofs, under the context `cardinal 2 add key`
    let id = a.log.id();
    let proof_ok = |k: &DeviceKeys, (m, p): &(Vec<u8>, Vec<u8>)| {
        Algorithm::MlDsa44
            .verify(k.signing.public_key(), ADD_KEY_CONTEXT, m, p)
            .is_ok()
    };
    assert!(proof_ok(&a.admin, &a.proof_genesis));
    assert!(proof_ok(&a.phone, &a.proof_added));
    assert!(!proof_ok(&a.phone, &a.proof_genesis));
    // pairing signs the same message
    assert_eq!(
        cardinal_contact::pairing::proof_message(&id, &a.phone.key(), 1, a.phone.link.public_key()),
        a.proof_added.0
    );
    // and the genesis is what the service writes but for its seals' bytes
    let made = IdentityLog::create_with(
        RecoveryPhrase::from_entropy(&fixed32("identity phrase")),
        &device("identity admin device"),
        HybridKeyPair::from_seed(&fixed32("identity encryption key 1")),
    )
    .unwrap();
    let theirs = made.log.get(&made.log.id()).unwrap();
    let ops = |e: &IdentityEntry| -> Vec<Record> {
        e.ops()
            .iter()
            .map(|o| {
                let r = o.record().clone();
                // a seal's bytes, and a proof's, come from fresh randomness
                match r.get(0).and_then(Value::as_uint) {
                    Some(3) => r.without(&[2, 3]),
                    Some(1) => r.without(&[5]),
                    _ => r,
                }
            })
            .collect()
    };
    assert_eq!(ops(theirs), ops(&a.genesis));
    assert_eq!(theirs.protocol(), a.genesis.protocol());

    let mut d = Doc::new(
        "identity.json",
        "identity entries",
        "One identity, Ana, made from a fixed phrase: its genesis entry, an \
         entry adding a device with its proof of possession, and an entry \
         setting a new encryption key with its wraps, recovery wrap and key \
         chain, and an entry listing a space key. The sealed records in them \
         are broken down in [keys.json](keys.json).",
    );
    d.heading("Inputs", "");
    d.input(
        "phrase entropy",
        "the 32 bytes of the 24 words",
        "identity phrase",
        &fixed32("identity phrase"),
    );
    d.text("phrase", "the 24 words", &a.phrase.to_words());
    d.hex(
        "root material",
        "80 bytes of `derive(\"root key\", entropy)`: SK.seed, SK.prf, PK.seed of \
         `slh_keygen_internal`, then the Ed25519 private key (algorithms/root-1.md)",
        &a.phrase.root_material()[..],
    );
    d.hex(
        "root key",
        "the SLH-DSA-SHAKE-128s public key, then the Ed25519 public key",
        a.root.public_key(),
    );
    d.hex(
        "root fingerprint",
        "`BLAKE3(BLAKE3(\"cardinal draft algorithm: root 1\") || root key)`",
        &a.root.fingerprint(),
    );
    d.value(
        "recovery public key",
        "the hybrid key pair from the phrase's recovery seed",
        &hybrid(a.recovery.public_key()),
    );
    d.hex(
        "admin device key",
        "ML-DSA-44 public key from the seed `ξ = fixed(\"identity admin device\")`",
        a.admin.signing.public_key(),
    );
    d.hex(
        "admin device fingerprint",
        "`BLAKE3(BLAKE3(\"cardinal draft algorithm: ML-DSA-44\") || admin device key)`",
        &a.admin.key(),
    );
    d.value(
        "admin device link key",
        "the hybrid key pair from the seed `fixed(\"identity admin device link\")`",
        &hybrid(a.admin.link.public_key()),
    );
    d.hex(
        "phone key",
        "ML-DSA-44 public key from the seed `ξ = fixed(\"identity phone\")`",
        a.phone.signing.public_key(),
    );
    d.hex(
        "phone fingerprint",
        "`BLAKE3(BLAKE3(\"cardinal draft algorithm: ML-DSA-44\") || phone key)`",
        &a.phone.key(),
    );
    d.hex(
        "phone space key",
        "Ed25519 public key from the seed `fixed(\"identity phone space\")`: its \
         space key of space suite 1",
        &a.phone.space_key(),
    );
    d.value(
        "phone link key",
        "the hybrid key pair from the seed `fixed(\"identity phone link\")`",
        &hybrid(a.phone.link.public_key()),
    );
    d.value(
        "encryption key 1",
        "the hybrid key pair from the seed `fixed(\"identity encryption key 1\")`",
        &hybrid(a.enc1.public_key()),
    );
    d.value(
        "encryption key 2",
        "the hybrid key pair from the seed `fixed(\"identity encryption key 2\")`",
        &hybrid(a.enc2.public_key()),
    );

    d.heading(
        "The genesis entry",
        "Signed by the root key, under `cardinal 2 object` over its id, the \
         SLH-DSA half's `opt_rand` `fixed(\"identity genesis signature\")` (16 \
         bytes); the signature record names the root by fingerprint. Its ops: \
         `add_key` of the whole root with its recovery public key, no field \
         7; `add_key` of the admin device, whole, with field 7 the ML-DSA-44 \
         algorithm id, its link key and proof; `set_recovery` naming no \
         guardians; `set_encryption_key` of encryption key 1, wrapped to the \
         admin device and to the recovery key. Its protocol record names the \
         zero base. In the genesis the binding of the proof and of the seals \
         is the root key's fingerprint.",
    );
    d.hex(
        "proof message",
        "`root fingerprint || admin device fingerprint || varint(2) || encoding of its link key`",
        &a.proof_genesis.0,
    );
    d.hex(
        "proof",
        "the admin device's ML-DSA-44 signature over it under `cardinal 2 add key`, \
         `rnd = fixed(\"identity admin device proof\")`",
        &a.proof_genesis.1,
    );
    d.record("inner record", "the genesis entry", a.genesis.record());
    d.record(
        "signed object",
        "the genesis as stored",
        &a.genesis.signed().to_record(),
    );
    d.hex("identity id", "the id of the genesis", &a.genesis.id());

    d.heading(
        "Adding a device",
        "Signed by the admin device, `rnd = fixed(\"identity added \
         signature\")`: `add_key` of the phone at device power (1), whole, \
         with field 7, its link key and proof, bound to the identity id, and \
         a `wrap` of encryption key 1 for it.",
    );
    d.hex(
        "proof message",
        "`identity id || phone fingerprint || varint(1) || encoding of its link key`",
        &a.proof_added.0,
    );
    d.hex(
        "proof",
        "the phone's ML-DSA-44 signature over it under `cardinal 2 add key`, \
         `rnd = fixed(\"identity phone proof\")`",
        &a.proof_added.1,
    );
    d.record("signed object", "the entry", &a.added.signed().to_record());
    d.hex("entry id", "its id", &a.added.id());

    d.heading(
        "A new encryption key",
        "Signed by the admin device, `rnd = fixed(\"identity rotated \
         signature\")`: `set_encryption_key` of encryption key 2, with a wrap \
         for each device (sorted by fingerprint), a recovery wrap to the \
         phrase's recovery key, and a key chain sealing encryption key 1 to \
         key 2.",
    );
    d.record(
        "signed object",
        "the entry",
        &a.rotated.signed().to_record(),
    );
    d.hex("entry id", "its id", &a.rotated.id());

    d.heading(
        "The admin device's space key",
        "Signed by the admin device, alone in its entry, `rnd = fixed(\"identity \
         admin space key listing signature\")`: `add_space_key` of its space key \
         of space suite 1, from the Ed25519 seed `fixed(\"identity admin device \
         space\")`, for its own key. The entries of the space vectors are signed \
         by it.",
    );
    d.hex(
        "space key",
        "the admin device's space key",
        &a.admin.space_key(),
    );
    d.record("signed object", "the entry", &a.listed.signed().to_record());
    d.hex("entry id", "its id", &a.listed.id());

    // A space key, in an entry of its own (D136, D187): the phone lists
    // its space key of space suite 1, which signs its entries in every
    // space of that suite.
    let mut with_key = a.log.clone_for_vectors();
    let suite = cardinal_identity::suites::space_suite_1();
    let space_key = a.phone.space_key();
    let listed = with_key
        .append(
            &Fixed(&a.phone.signing, LISTED_RND),
            vec![IdentityOp::add_space_key(a.phone.key(), suite, &space_key)],
        )
        .unwrap();
    let st = with_key.state();
    assert!(st.is_valid(&listed.id()));
    assert_eq!(
        st.space_key_at(&a.phone.key(), &suite, &listed.id()),
        Some(&space_key[..])
    );
    d.heading(
        "A space key",
        "Signed by the phone, alone in its entry, `rnd = fixed(\"identity space \
         key listing signature\")`: `add_space_key` of its space key of space \
         suite 1 for its own key (identity.md, Space keys; suites/space-1.md).",
    );
    d.hex(
        "space suite",
        "the suite it names, `BLAKE3(\"cardinal draft space suite: 1\")`",
        &suite,
    );
    d.hex(
        "space key",
        "the phone's space key, as in Inputs",
        &space_key,
    );
    d.record("signed object", "the entry", &listed.signed().to_record());
    d.hex("entry id", "its id", &listed.id());

    // A genesis of a base this software does not know, signed under a
    // suite whose keys and signatures are of other lengths: held unjudged
    // (D118), and known by the id the base's rule gives over whatever keys
    // it names.
    let held = held_identity_genesis();
    let held_entry = IdentityEntry::decode(&held.signed.encode()).unwrap();
    assert!(held_entry.is_unjudged() && held_entry.is_genesis());
    assert_eq!(held_entry.id(), held.id);
    assert_eq!(IdentityLog::from_genesis(held_entry).unwrap().id(), held.id);
    d.heading(
        "A genesis held unjudged",
        "A genesis whose protocol record names a base this software does not \
         know, signed under another suite: a key of 1,312 bytes and a \
         signature of 2,420. A device holds it unjudged (D118), and knows it \
         by its id, `BLAKE3({1: body, 2: keys})` over the keys' bytes \
         whatever their length: the id rule is the base's, for any suite.",
    );
    d.input("base", "the base it names", HELD_BASE, &held.base);
    d.input("key", "the signature record's key", HELD_KEY, &held.key);
    d.input(
        "signature",
        "the signature record's signature",
        HELD_SIGNATURE,
        &held.signature,
    );
    d.record("inner record", "the genesis entry", &held.body);
    d.record("signed object", "the genesis as stored", &held.signed);
    d.record(
        "id input",
        "`{1: body, 2: keys}`, whose `BLAKE3` is the id",
        &held.id_input,
    );
    d.hex("identity id", "the id of the genesis", &held.id);

    // Refused: the phone added with a proof of possession made for
    // something else. Each signature is good and the key is the phone's;
    // what the proof covers is not what the op says.
    d.heading(
        "Refused",
        "Entries adding the phone as \"Adding a device\" does, signed as it \
         is and without the `wrap`, each with a proof that is a good \
         signature by the phone over a message for something else. Each is \
         stored, as any invalid entry is, and is not valid: the phone is no \
         device of the identity.",
    );
    let phone_link = a.phone.link.public_key();
    let by_phone = Fixed(&a.phone.signing, PHONE_PROOF_RND);
    for (name, what, binding, power, link) in [
        (
            "a proof at another power",
            "the proof is for admin power (2), the op says device (1)",
            id,
            Power::Admin,
            phone_link,
        ),
        (
            "a proof for another link key",
            "the proof is over the admin device's link key",
            id,
            Power::Device,
            a.admin.link.public_key(),
        ),
        (
            "a proof for another identity",
            "the proof's binding is the root's fingerprint, not the identity id",
            a.root.fingerprint(),
            Power::Device,
            phone_link,
        ),
    ] {
        let proof = add_key_proof(&by_phone, &binding, power, Some(link)).unwrap();
        let e = EntryBuilder::new(id, &[id])
            .op(IdentityOp::add_key(
                a.phone.signing.public_key(),
                Algorithm::MlDsa44,
                Power::Device,
                Some(phone_link),
                Some(proof),
                None,
            ))
            .sign(&Fixed(&a.admin.signing, ADDED_RND))
            .unwrap();
        d.refused(name, what, &e.signed().to_record().encode());
    }

    // read back
    let v = d.check();
    let refused = v.refused("Refused");
    assert_eq!(refused.len(), 3);
    for (name, bytes) in refused {
        let g = IdentityEntry::decode(&v.bytes("The genesis entry", "signed object")).unwrap();
        let mut log = IdentityLog::from_genesis(g).unwrap();
        let e = IdentityEntry::decode(&bytes).unwrap();
        log.insert_bytes(&bytes).unwrap();
        let st = log.state();
        assert!(!st.is_valid(&e.id()), "{name}");
        assert_eq!(st.power(&a.phone.key()), None, "{name}");
    }
    let g = IdentityEntry::decode(&v.bytes("The genesis entry", "signed object")).unwrap();
    assert_eq!(g.id(), v.b32("The genesis entry", "identity id"));
    assert_eq!(
        g.record().encode(),
        v.bytes("The genesis entry", "inner record")
    );
    let mut log = IdentityLog::from_genesis(g).unwrap();
    for h in [
        "Adding a device",
        "A new encryption key",
        "The admin device's space key",
    ] {
        let e = IdentityEntry::decode(&v.bytes(h, "signed object")).unwrap();
        assert_eq!(e.id(), v.b32(h, "entry id"), "{h}");
        log.insert_bytes(&e.encode()).unwrap();
    }
    let h = "A space key";
    let e = IdentityEntry::decode(&v.bytes(h, "signed object")).unwrap();
    assert_eq!(e.id(), v.b32(h, "entry id"));
    log.insert_bytes(&e.encode()).unwrap();
    let st = log.state();
    assert_eq!(st.valid.len(), 5);
    assert_eq!(
        st.space_key_at(
            &v.b32("Inputs", "phone fingerprint"),
            &v.b32(h, "space suite"),
            &e.id()
        ),
        Some(&v.bytes(h, "space key")[..])
    );
    let phrase = RecoveryPhrase::parse(v.string("Inputs", "phrase")).unwrap();
    assert_eq!(
        &phrase.entropy()[..],
        &v.bytes("Inputs", "phrase entropy")[..]
    );
    assert_eq!(
        &phrase.root_signing_key().public_key()[..],
        &v.bytes("Inputs", "root key")[..]
    );
    assert_eq!(
        &phrase.root_material()[..],
        &v.bytes("Inputs", "root material")[..]
    );
    assert_eq!(
        Algorithm::Root1.fingerprint(&v.bytes("Inputs", "root key")),
        v.b32("Inputs", "root fingerprint")
    );
    assert_eq!(
        st.power(&v.b32("Inputs", "phone fingerprint")),
        Some(Power::Device)
    );
    for (h, key) in [
        ("The genesis entry", "admin device key"),
        ("Adding a device", "phone key"),
    ] {
        Algorithm::MlDsa44
            .verify(
                &v.bytes("Inputs", key),
                ADD_KEY_CONTEXT,
                &v.bytes(h, "proof message"),
                &v.bytes(h, "proof"),
            )
            .unwrap();
    }

    let h = "A genesis held unjudged";
    let held = IdentityEntry::decode(&v.bytes(h, "signed object")).unwrap();
    assert!(held.is_unjudged());
    assert_eq!(held.id(), v.b32(h, "identity id"));
    assert_eq!(
        &blake3::hash(&v.bytes(h, "id input")).as_bytes()[..],
        &held.id()[..]
    );
    let log = IdentityLog::from_genesis(held).unwrap();
    assert_eq!(log.state().unknown_base, Some(v.b32(h, "base")));
}

const HELD_BASE: &str = "held base";
const HELD_KEY: &str = "held genesis key";
const HELD_SIGNATURE: &str = "held genesis signature";

/// A genesis of a base this software does not know, under a suite whose
/// key and signature are of other lengths than suite 1's.
struct Held {
    base: [u8; 32],
    key: Vec<u8>,
    signature: Vec<u8>,
    body: Record,
    signed: Record,
    id_input: Record,
    id: [u8; 32],
}

fn held_genesis(body: Record) -> Held {
    let key = fixed(HELD_KEY, 1312);
    let signature = fixed(HELD_SIGNATURE, 2420);
    let sig = Record::new()
        .with(1, key.clone())
        .with(2, signature.clone());
    let signed = Record::new()
        .with(0, 1u32)
        .with(1, body.encode())
        .with(2, vec![Value::from(sig)]);
    let id_input = Record::new()
        .with(1, body.encode())
        .with(2, Value::list([Value::from(key.clone())]));
    let id = *blake3::hash(&id_input.encode()).as_bytes();
    Held {
        base: fixed32(HELD_BASE),
        key,
        signature,
        body,
        signed,
        id_input,
        id,
    }
}

/// An identity genesis that names `fixed("held base")` and nothing else.
fn held_identity_genesis() -> Held {
    let body = Record::new()
        .with(0, 2u32)
        .with(5, Record::new().with(1, fixed32(HELD_BASE)));
    held_genesis(body)
}

#[test]
fn wraps_key_chains_and_recovery_wraps() {
    let a = ana();
    let id = a.log.id();
    // each opens with its recipient's private key, to what was sealed
    let keys: Vec<(&str, &HybridKeyPair)> = vec![
        ("genesis wrap", &a.admin.link),
        ("genesis recovery wrap", &a.recovery),
        ("phone wrap", &a.phone.link),
        ("rotation wrap admin", &a.admin.link),
        ("rotation wrap phone", &a.phone.link),
        ("rotation recovery wrap", &a.recovery),
        ("key chain", &a.enc2),
    ];
    for s in &a.seals {
        let (_, k) = keys.iter().find(|(l, _)| *l == s.label).unwrap();
        let pt = open(k, &s.sealed, &s.context).unwrap();
        assert_eq!(&pt[..], &s.plaintext[..], "{}", s.label);
        assert_eq!(k.public_key(), &s.recipient, "{}", s.label);
    }
    let (_, _, epoch_wrap, epoch) = files_space(&a);
    assert_eq!(epoch_wrap.context, EpochKey::wrap_context(&epoch.id()));
    let opened = EpochKey::open_wraps(
        std::slice::from_ref(&epoch_wrap.sealed),
        &epoch.id(),
        &[&a.enc2],
    )
    .unwrap();
    assert_eq!(opened.bytes(), &fixed32("space epoch key"));

    let mut d = Doc::new(
        "keys.json",
        "wraps, key chains, recovery wraps and an epoch's wraps",
        "Every sealed record of [identity.json](identity.json), and the wrap of \
         [space.json](space.json)'s epoch key, broken down: recipient, context, \
         plaintext, the randomness of the sealing, and the sealed record \
         ([crypto.md](../spec/crypto.md#sealing)). The plaintext of a wrap, \
         a recovery wrap or a key chain record is the 96 bytes of a hybrid \
         private key: the X25519 private key, then the ML-KEM-768 seed `d || \
         z`. That of an epoch's wrap is the 32-byte epoch key.",
    );
    d.heading(
        "Bindings",
        "The binding of a seal's context: the root key's fingerprint in the \
         genesis, the identity id outside it.",
    );
    d.hex("identity id", "the binding outside the genesis", &id);
    d.hex(
        "root fingerprint",
        "the binding in the genesis",
        &a.root.fingerprint(),
    );
    d.heading("Wraps", "Context `\"identity key\" || binding`.");
    for s in a
        .seals
        .iter()
        .filter(|s| s.context.starts_with(WRAP_CONTEXT))
    {
        d.sealing(s);
    }
    d.heading(
        "Recovery wraps",
        "Context `\"recovery wrap\" || binding`, to the recovery public key \
         of the phrase. [guardians.json](guardians.json) has one to a guardian key.",
    );
    for s in a
        .seals
        .iter()
        .filter(|s| s.context.starts_with(RECOVERY_WRAP_CONTEXT))
    {
        d.sealing(s);
    }
    d.heading(
        "A key chain",
        "Context `\"key chain\" || identity id`: encryption key 1 sealed to \
         encryption key 2.",
    );
    for s in a
        .seals
        .iter()
        .filter(|s| s.context.starts_with(KEY_CHAIN_CONTEXT))
    {
        d.sealing(s);
    }
    d.heading(
        "An epoch's wrap",
        "Context `\"space key\" || epoch id`: the epoch key of the space in \
         [space.json](space.json), sealed to Ana's encryption key 2.",
    );
    d.sealing(&epoch_wrap);

    // read back: each sealed record opens, by its recipient's private key
    // and the context as written, to the plaintext as written
    let v = d.check();
    let mut opened = 0;
    for (heading, label, k) in [
        ("Wraps", "genesis wrap", &a.admin.link),
        ("Wraps", "phone wrap", &a.phone.link),
        ("Wraps", "rotation wrap admin", &a.admin.link),
        ("Wraps", "rotation wrap phone", &a.phone.link),
        ("Recovery wraps", "genesis recovery wrap", &a.recovery),
        ("Recovery wraps", "rotation recovery wrap", &a.recovery),
        ("A key chain", "key chain", &a.enc2),
        ("An epoch's wrap", "epoch wrap", &a.enc2),
    ] {
        let sealed = Sealed::decode(&v.bytes(heading, &format!("{label}: sealed"))).unwrap();
        let context = v.bytes(heading, &format!("{label}: context"));
        let pt = open(k, &sealed, &context).unwrap();
        assert_eq!(
            &pt[..],
            &v.bytes(heading, &format!("{label}: plaintext"))[..]
        );
        assert_eq!(
            k.public_key().fingerprint(),
            v.b32(heading, &format!("{label}: recipient fingerprint"))
        );
        opened += 1;
    }
    assert_eq!(opened, a.seals.len() + 1);
}

// ---- guardians ------------------------------------------------------------

/// A guardian's persona (`identity.md#personas`), made as the reference
/// service makes one: its root from 32 bytes of entropy, as a phrase's;
/// a genesis as Ana's, its device at admin power, a policy naming no
/// guardians, and its encryption key wrapped to the device and to the
/// persona's recovery key. Every input is drawn from `guardian persona n`.
struct GuardianPersona {
    n: usize,
    entropy: [u8; 32],
    root: RootKey,
    recovery: HybridKeyPair,
    device: DeviceKeys,
    enc: HybridKeyPair,
    wrap: Sealing,
    rwrap: Sealing,
    genesis: IdentityEntry,
}

impl GuardianPersona {
    /// The persona's identity id: the id of its genesis.
    fn id(&self) -> [u8; 32] {
        self.genesis.id()
    }
}

fn guardian_persona(n: usize) -> GuardianPersona {
    let entropy = fixed32(&format!("guardian persona {n} entropy"));
    let phrase = RecoveryPhrase::from_entropy(&entropy);
    let root = phrase.root_signing_key();
    let recovery = phrase.recovery_key_pair();
    let device = device(&format!("guardian persona {n} device"));
    let enc = HybridKeyPair::from_seed(&fixed32(&format!("guardian persona {n} encryption key")));
    let binding = root.fingerprint();
    let link = device.link.public_key();
    let proof = add_key_proof(
        &Fixed(
            &device.signing,
            &format!("guardian persona {n} device proof"),
        ),
        &binding,
        Power::Admin,
        Some(link),
    )
    .unwrap();
    let secret = enc.secret_bytes();
    let wrap = seal_as(
        &format!("guardian persona {n} wrap"),
        link,
        &secret[..],
        WRAP_CONTEXT,
        &binding,
    );
    let rwrap = seal_as(
        &format!("guardian persona {n} recovery wrap"),
        recovery.public_key(),
        &secret[..],
        RECOVERY_WRAP_CONTEXT,
        &binding,
    );
    let genesis = EntryBuilder::genesis(Protocol::draft())
        .op(IdentityOp::add_key(
            root.public_key(),
            Algorithm::Root1,
            Power::Root,
            None,
            None,
            Some(recovery.public_key()),
        ))
        .op(IdentityOp::add_key(
            device.signing.public_key(),
            Algorithm::MlDsa44,
            Power::Admin,
            Some(link),
            Some(proof),
            None,
        ))
        .op(IdentityOp::set_recovery_unguarded(None, None))
        .op(IdentityOp::set_encryption_key(
            enc.public_key(),
            &[Wrap {
                target: device.key(),
                fingerprint: enc.public_key().fingerprint(),
                sealed: wrap.sealed.clone(),
            }],
            std::slice::from_ref(&rwrap.sealed),
            &[],
        ))
        .sign(&Fixed(
            &root,
            &format!("guardian persona {n} genesis signature"),
        ))
        .unwrap();
    GuardianPersona {
        n,
        entropy,
        root,
        recovery,
        device,
        enc,
        wrap,
        rwrap,
        genesis,
    }
}

#[test]
fn guardian_commitments_and_shares() {
    let a = ana();
    let mut log = a.log.clone_for_vectors();
    let id = log.id();
    let g = fixed32("guardian key g");
    let c1 = fixed32("guardian polynomial 1");
    let shares = shamir::split_with(&g, &[&c1], 3).unwrap();
    let gk = HybridKeyPair::from_seed(&g);
    let personas: Vec<GuardianPersona> = (1..=3).map(guardian_persona).collect();
    let mut commitments = Vec::new();
    let mut records = Vec::new();
    let mut sealings = Vec::new();
    for (i, p) in personas.iter().enumerate() {
        let salt = fixed32(&format!("guardian salt {}", i + 1));
        commitments.push(guardian_commitment(&salt, &p.id()));
        let record = GuardianRecord {
            position: i as u64 + 1,
            salt,
            share: Some(shares[i].clone()),
        };
        let s = seal_as(
            &format!("guardian record {}", i + 1),
            p.enc.public_key(),
            &record.to_record().encode(),
            RECOVERY_SHARE_CONTEXT,
            &id,
        );
        records.push((record, s.sealed.clone()));
        sealings.push(s);
    }
    let gwrap = seal_as(
        "guardian key recovery wrap",
        gk.public_key(),
        &a.enc2.secret_bytes()[..],
        RECOVERY_WRAP_CONTEXT,
        &id,
    );
    let sealed: Vec<Sealed> = records.iter().map(|(_, s)| s.clone()).collect();
    let op = IdentityOp::set_recovery(
        &commitments,
        2,
        cardinal_identity::guardians::DEFAULT_DELAY,
        &sealed,
        Some(gk.public_key()),
        std::slice::from_ref(&gwrap.sealed),
        Some(id),
        None,
    );
    // the first guardians: the root names them, under the policy of the
    // genesis, which names none
    let entry = EntryBuilder::new(id, &[a.rotated.id()])
        .op(op)
        .sign(&Fixed(&a.root, "guardians policy signature"))
        .unwrap();
    log.insert_bytes(&entry.encode()).unwrap();
    // read back: the policy, each guardian's record by its own key, the
    // key from any two shares, and the recovery wrap by that key
    let policy = log.policy(&entry.id()).unwrap();
    assert_eq!(policy.commitments, commitments);
    assert_eq!(policy.threshold, 2);
    assert_eq!(policy.guardian_key.as_ref(), Some(gk.public_key()));
    for (i, p) in personas.iter().enumerate() {
        let rec = log
            .guardian_record(&policy, &p.id(), std::slice::from_ref(&p.enc))
            .unwrap();
        assert_eq!(rec, records[i].0);
    }
    for pair in [[0, 1], [0, 2], [1, 2]] {
        let two: Vec<Share> = pair.iter().map(|i| shares[*i].clone()).collect();
        assert_eq!(*shamir::combine(&two).unwrap(), g);
    }
    let pt = open(&gk, &gwrap.sealed, &gwrap.context).unwrap();
    assert_eq!(&pt[..], &a.enc2.secret_bytes()[..]);
    // a commitment is the keyed hash the specification writes
    let mut input = b"cardinal guardian".to_vec();
    input.extend_from_slice(&personas[0].id());
    let salt1 = fixed32("guardian salt 1");
    assert_eq!(
        commitments[0],
        *blake3::keyed_hash(&salt1, &input).as_bytes()
    );

    let mut d = Doc::new(
        "guardians.json",
        "guardian commitments, records and shares",
        "Ana names three guardians, threshold 2, with a guardian key: the \
         `set_recovery` her root writes under the policy of her genesis, \
         which names none ([identity.md](../spec/identity.md#hidden-guardians), \
         [#data-recovery](../spec/identity.md#data-recovery)). Each guardian \
         is a persona made from its entropy, its genesis given here. Two of \
         them recover Ana end to end: a `recover`, their endorsements and \
         confirmations, the recovery in effect, and the guardian key rebuilt \
         from the shares their confirmations carry.",
    );
    d.heading("The identity", "");
    d.hex("identity id", "Ana's", &id);
    d.heading(
        "The guardian key and its shares",
        "`g` is the guardian key's 32 bytes; its hybrid key pair is the one \
         generated from `g` as a seed. Shamir over GF(2^8), reduction \
         polynomial x^8 + x^4 + x^3 + x + 1: byte `j` of share `i` is \
         `g[j] + c1[j]·i`, so any two of the three give `g`.",
    );
    d.input("g", "the guardian key", "guardian key g", &g);
    d.input("c1", "the coefficients of x", "guardian polynomial 1", &c1);
    d.value("guardian public key", "from `g`", &hybrid(gk.public_key()));
    for (i, s) in shares.iter().enumerate() {
        let r = Record::new().with(1, s.x as u64).with(2, &s.y[..]);
        d.record(
            &format!("share {}", i + 1),
            "`{1: i, 2: the 32 values at x = i}`",
            &r,
        );
    }
    d.heading(
        PERSONAS,
        "Each guardian acts through a persona (`identity.md#personas`), and \
         persona i, the identity id the commitments below are keyed on, is \
         the id of its genesis. Its root is made from 32 bytes of entropy, \
         `fixed(\"guardian persona i entropy\")`, as a recovery phrase's is \
         (the root material is `derive(\"root key\", entropy)`, \
         algorithms/root-1.md). Its genesis is as Ana's: the root, the \
         guardian's device at admin power with its proof, a policy naming no \
         guardians, and its encryption key, wrapped to the device and to the \
         persona's recovery key. The device's key is from the seed `ξ = \
         fixed(\"guardian persona i device\")`, its link key from \
         `fixed(\"guardian persona i device link\")`, the encryption key from \
         `fixed(\"guardian persona i encryption key\")`. Signatures: SLH-DSA's \
         `opt_rand` is the first 16 bytes of `fixed(\"guardian persona i \
         genesis signature\")`, ML-DSA's `rnd` `fixed(\"guardian persona i \
         device proof\")`.",
    );
    for p in &personas {
        let n = p.n;
        d.input(
            &format!("persona {n} entropy"),
            "the 32 bytes its root is made from, as a phrase's",
            &format!("guardian persona {n} entropy"),
            &p.entropy,
        );
        d.hex(
            &format!("persona {n} root key"),
            "SLH-DSA-SHAKE-128s, then Ed25519",
            p.root.public_key(),
        );
        d.hex(
            &format!("persona {n} root fingerprint"),
            "`BLAKE3(BLAKE3(\"cardinal draft algorithm: root 1\") || root key)`",
            &p.root.fingerprint(),
        );
        d.value(
            &format!("persona {n} recovery public key"),
            "the hybrid key pair from its recovery seed",
            &hybrid(p.recovery.public_key()),
        );
        d.hex(
            &format!("persona {n} device key"),
            &format!(
                "ML-DSA-44 public key from the seed `ξ = fixed(\"guardian persona {n} device\")`"
            ),
            p.device.signing.public_key(),
        );
        d.value(
            &format!("persona {n} device link key"),
            &format!(
                "the hybrid key pair from the seed `fixed(\"guardian persona {n} device link\")`"
            ),
            &hybrid(p.device.link.public_key()),
        );
        d.value(
            &format!("persona {n} encryption key"),
            &format!("from the seed `fixed(\"guardian persona {n} encryption key\")`"),
            &hybrid(p.enc.public_key()),
        );
        d.sealing(&p.wrap);
        d.sealing(&p.rwrap);
        d.record(
            &format!("persona {n} genesis"),
            "its genesis, as stored",
            &p.genesis.signed().to_record(),
        );
        d.hex(
            &format!("persona {n}"),
            "its identity id, the id of its genesis",
            &p.id(),
        );
    }
    d.heading(
        "Commitments and records",
        "`commitment = BLAKE3.keyed_hash(salt, \"cardinal guardian\" || persona id)`, \
         persona i being the identity id above; each record `{1: i, 2: salt, \
         3: share}` is sealed to persona i's encryption key with context \
         `\"recovery share\" || identity id`.",
    );
    for (i, _) in personas.iter().enumerate() {
        let n = i + 1;
        d.input(
            &format!("salt {n}"),
            "its salt",
            &format!("guardian salt {n}"),
            &records[i].0.salt,
        );
        d.hex(
            &format!("commitment {n}"),
            "its commitment",
            &commitments[i],
        );
        d.record(
            &format!("record {n}"),
            "the guardian record, before sealing",
            &records[i].0.to_record(),
        );
    }
    for s in &sealings {
        d.sealing(s);
    }
    d.heading(
        "The recovery wrap to the guardian key",
        "Encryption key 2 sealed to the guardian public key, field 6.",
    );
    d.sealing(&gwrap);
    d.heading(
        "The entry",
        "Signed by the root: `set_recovery` with fields 1 to 7; field 7 names \
         the genesis, whose policy it changes; the delay is the reference \
         service's, seven days.",
    );
    d.record("signed object", "the entry", &entry.signed().to_record());
    d.hex("entry id", "its id", &entry.id());
    let made = recovery_sections(&mut d, &a, &log, &entry, &shares, &personas);
    removal_vectors(&a, &entry, &made);

    // read back: the entry by a log of Ana's, each persona from its
    // entropy and genesis, each commitment from its salt and persona,
    // each record by its persona's key, the guardian key from any two
    // shares
    let v = d.check();
    let mut again = a.log.clone_for_vectors();
    let e = IdentityEntry::decode(&v.bytes("The entry", "signed object")).unwrap();
    assert_eq!(e.id(), v.b32("The entry", "entry id"));
    again.insert_bytes(&e.encode()).unwrap();
    assert_eq!(again.policy(&e.id()).unwrap(), policy);
    let mut persona_logs = Vec::new();
    for p in &personas {
        let n = p.n;
        let entropy = v.b32(PERSONAS, &format!("persona {n} entropy"));
        let phrase = RecoveryPhrase::from_entropy(&entropy);
        let root = phrase.root_signing_key();
        assert_eq!(
            &root.public_key()[..],
            &v.bytes(PERSONAS, &format!("persona {n} root key"))[..]
        );
        assert_eq!(
            root.fingerprint(),
            v.b32(PERSONAS, &format!("persona {n} root fingerprint"))
        );
        assert_eq!(
            phrase.recovery_key_pair().public_key().encode(),
            v.bytes(PERSONAS, &format!("persona {n} recovery public key"))
        );
        let genesis =
            IdentityEntry::decode(&v.bytes(PERSONAS, &format!("persona {n} genesis"))).unwrap();
        assert_eq!(genesis, p.genesis);
        let plog = IdentityLog::from_genesis(genesis).unwrap();
        assert_eq!(plog.id(), v.b32(PERSONAS, &format!("persona {n}")));
        let st = plog.state();
        assert!(st.roots.contains_key(&root.fingerprint()));
        assert!(st.keys.contains_key(&p.device.key()));
        assert_eq!(
            st.encryption_key.as_ref().map(|k| k.public.encode()),
            Some(v.bytes(PERSONAS, &format!("persona {n} encryption key")))
        );
        // its wraps open, with the device's link key and with the
        // persona's recovery key, to its encryption key
        let recovery = phrase.recovery_key_pair();
        for (label, key) in [
            (format!("guardian persona {n} wrap"), &p.device.link),
            (format!("guardian persona {n} recovery wrap"), &recovery),
        ] {
            let sealed = Sealed::decode(&v.bytes(PERSONAS, &format!("{label}: sealed"))).unwrap();
            let pt = open(
                key,
                &sealed,
                &v.bytes(PERSONAS, &format!("{label}: context")),
            )
            .unwrap();
            assert_eq!(&pt[..], &p.enc.secret_bytes()[..], "{label}");
        }
        persona_logs.push(plog);
    }
    let h = "Commitments and records";
    for (i, p) in personas.iter().enumerate() {
        let n = i + 1;
        let mut input = b"cardinal guardian".to_vec();
        input.extend_from_slice(&v.bytes(PERSONAS, &format!("persona {n}")));
        assert_eq!(
            *blake3::keyed_hash(&v.b32(h, &format!("salt {n}")), &input).as_bytes(),
            v.b32(h, &format!("commitment {n}"))
        );
        let label = format!("guardian record {n}");
        let sealed = Sealed::decode(&v.bytes(h, &format!("{label}: sealed"))).unwrap();
        let pt = open(&p.enc, &sealed, &v.bytes(h, &format!("{label}: context"))).unwrap();
        assert_eq!(&pt[..], &v.bytes(h, &format!("record {n}"))[..]);
        let rec = GuardianRecord::from_record(&Record::decode(&pt).unwrap()).unwrap();
        assert_eq!(rec, records[i].0);
        // and the node finds it as the persona's own record
        assert_eq!(
            again.guardian_record(&policy, &persona_logs[i].id(), std::slice::from_ref(&p.enc)),
            Some(rec)
        );
    }
    let share = |n: usize| {
        let r = Record::decode(&v.bytes("The guardian key and its shares", &format!("share {n}")))
            .unwrap();
        Share {
            x: r.uint(1).unwrap() as u8,
            y: zeroize::Zeroizing::new(r.bytes_n::<32>(2).unwrap()),
        }
    };
    let g_back = v.b32("The guardian key and its shares", "g");
    assert_eq!(*shamir::combine(&[share(1), share(3)]).unwrap(), g_back);
    assert_eq!(
        v.b32(SHAMIR, "g from shares 1 and 3"),
        *shamir::combine(&[share(3), share(1)]).unwrap()
    );
    check_recovery_sections(&v, &a, &again, &policy, &personas, made);
}

// ---- a recovery by guardians ----------------------------------------------

/// `removal.json` (`link.md#identity-binding`, D287, D296): what a device
/// whose key a log removed is sent before its session closes, here Ana's
/// phone removed by the recovery of guardians.json.
fn removal_vectors(a: &Ana, policy: &IdentityEntry, made: &RecoveryMade) {
    let (sent, removals) = &made.removal;
    let mut d = Doc::new(
        "removal.json",
        "What a removed device is sent",
        "A device whose session claim names a key its identity's log removed is sent, \
         before the session closes, the log as far as its removal: the entries that \
         removed the key and their causal past, and, of the guardians' logs, only the \
         confirmations of a decision in that past, each with its causal past; never an \
         entry written after the removal or concurrent with it, never a whole guardian's \
         log (`link.md#identity-binding`, D287, D296). They go in one `objects` message \
         under the identity's log label (`sync.md`), in this order.",
    );
    d.heading(
        "Ana's phone, removed by a recovery",
        "Over guardians.json's recovery: Ana's log with its `set_recovery` and `recover` \
         (identity.json's four entries before them, the admin device's space key listing \
         concurrent with the `recover`), and the logs of personas 1 and 2, each its \
         genesis, endorsement and confirmation. The `recover` keeps no key, so it removes \
         the phone of identity.json. The phone is sent Ana's genesis, the device added, \
         the new encryption key, the `set_recovery` and the `recover`, in log order, then \
         persona 1's and persona 2's genesis, endorsement and confirmation: the \
         confirmation's causal past. Not the space key listing, which is concurrent with \
         the `recover`. Persona 3, who did not act, sends nothing.",
    );
    d.hex(
        "label",
        "the identity's log label (`sync.md`)",
        &cardinal_sync::identity_log_label(&a.log.id()),
    );
    d.value(
        "removals",
        "the ids of the entries that removed the phone's key: the `recover`",
        &Value::list(removals.iter().map(|e| Value::from(*e))),
    );
    d.value(
        "sent",
        "the ids of the entries sent, in order",
        &Value::list(sent.iter().map(|e| Value::from(*e))),
    );
    let mut want = vec![
        a.genesis.id(),
        a.added.id(),
        a.rotated.id(),
        policy.id(),
        made.recover.id(),
    ];
    for (endorse, confirm) in &made.acts {
        let genesis = endorse.parents()[0];
        want.extend([genesis, endorse.id(), confirm.id()]);
    }
    assert_eq!(sent, &want);
    assert_eq!(removals, &vec![made.recover.id()]);
    assert!(!sent.contains(&a.listed.id()));
    let v = d.check();
    assert_eq!(
        v.b32("Ana's phone, removed by a recovery", "label"),
        cardinal_sync::identity_log_label(&a.log.id())
    );
}

const PERSONAS: &str = "The guardians' personas";
const SHAMIR: &str = "Shamir: the key from two shares";
const RECOVER: &str = "A recovery: the `recover`";
const FINGERPRINTS: &str = "Fingerprints read to the person";
const ACTS: &str = "The guardians' acts";
const APPROVED: &str = "The recovery in effect";
const OBJECT: &str = "An objection";
const ACCOUNT_NODES: &str = "Account nodes";
const RELATIONSHIP_NODES: &str = "Relationship nodes";

/// The guardians who act on the `recover`: personas 1 and 2, the
/// threshold.
const ACTING: usize = 2;

/// What [`recovery_sections`] made, checked against the file read back.
struct RecoveryMade {
    recover: IdentityEntry,
    /// Each acting guardian's `endorse` and `confirm`, in persona order.
    acts: Vec<(IdentityEntry, IdentityEntry)>,
    object: IdentityEntry,
    /// The guardians node's guardians and personas, in commitment order.
    named: Vec<([u8; 32], [u8; 32])>,
    account: [u8; 32],
    relationship: [u8; 32],
    /// What Ana's phone, removed by the recovery, is sent (D296): the ids
    /// in order, and the removal's.
    removal: (Vec<[u8; 32]>, Vec<[u8; 32]>),
}

/// The five-word fingerprint (`identity.md#how-guardians-act`): the
/// digest, its first 55 bits as five 11-bit indexes (each two bytes, big
/// endian), and the words.
fn five_words(d: &mut Doc, name: &str, input: &str, digest: &[u8; 32], words: &str) {
    let bits = u64::from_be_bytes(digest[..8].try_into().unwrap());
    let idx: Vec<u16> = (0..5)
        .map(|i| ((bits >> (53 - 11 * i)) & 0x7ff) as u16)
        .collect();
    let shown: Vec<&str> = idx
        .iter()
        .map(|n| cardinal_crypto::bip39::word(*n))
        .collect();
    assert_eq!(shown.join(" "), words, "{name}");
    d.hex(
        &format!("{name}: digest"),
        &format!("`BLAKE3({input})`"),
        digest,
    );
    let b: Vec<u8> = idx.iter().flat_map(|n| n.to_be_bytes()).collect();
    d.hex(
        &format!("{name}: word indexes"),
        "the digest's first 55 bits, most significant first, as five 11-bit \
         indexes into the BIP-39 English list, each written here as two \
         bytes, big endian",
        &b,
    );
    d.text(
        &format!("{name}: words"),
        "the five words, joined by single spaces",
        words,
    );
}

/// A `create` op as its record, as the service writes it in a space of
/// `profile`: a kind that has no name there with the empty name (D264).
fn create(d: &mut Doc, profile: Profile, name: &str, what: &str, op: &SpaceOp) {
    let written = cardinal_space::state::as_written(profile, vec![op.clone()], |_| None);
    d.record(name, what, written[0].record());
}

/// The share a `confirm` carries, sealed, if it is one.
fn confirm_share(e: &IdentityEntry) -> Option<Sealed> {
    e.ops().iter().find_map(|o| match o.body() {
        cardinal_identity::entry::OpBody::Confirm { share, .. } => share.clone(),
        _ => None,
    })
}

/// The sections a recovery by guardians adds to guardians.json: the
/// guardian key from two shares, a `recover` under the policy of the
/// section above, its fingerprint and the policy's change fingerprint,
/// the `endorse` and `confirm` of two guardians, the recovery in effect
/// and the guardian key rebuilt from their shares, an `object` by Ana's
/// admin device, and the account and relationship nodes guardians and
/// recovery use.
fn recovery_sections(
    d: &mut Doc,
    a: &Ana,
    log: &IdentityLog,
    policy_entry: &IdentityEntry,
    shares: &[Share],
    personas: &[GuardianPersona],
) -> RecoveryMade {
    let id = log.id();
    let policy_id = policy_entry.id();

    d.heading(
        SHAMIR,
        "Lagrange interpolation at zero over GF(2^8), byte by byte, of shares \
         1 and 3 above: it gives `g`.",
    );
    let g13 = shamir::combine(&[shares[0].clone(), shares[2].clone()]).unwrap();
    assert_eq!(*g13, fixed32("guardian key g"));
    d.hex(
        "g from shares 1 and 3",
        "the guardian key, rebuilt",
        &g13[..],
    );

    // The new device: a new phrase, its root, and the link key that
    // receives the shares. It keeps no key (D80), and its parents are the
    // policy's entry, which it must descend from.
    let new_entropy = fixed32("recovery new phrase");
    let new_phrase = RecoveryPhrase::from_entropy(&new_entropy);
    let new_root = new_phrase.root_signing_key();
    let new_recovery = new_phrase.recovery_key_pair();
    let new_link_seed = fixed32("recovery new device link");
    let new_link = HybridKeyPair::from_seed(&new_link_seed);
    let recover = EntryBuilder::new(id, &[policy_id])
        .op(IdentityOp::recover(
            new_root.public_key(),
            &[],
            new_link.public_key(),
            policy_id,
            new_recovery.public_key(),
        ))
        .sign(&Fixed(&new_root, "recovery recover signature"))
        .unwrap();
    let mut with = log.clone_for_vectors();
    with.insert_bytes(&recover.encode()).unwrap();
    let r = with.recovery(&recover.id()).unwrap();
    assert!(r.keep.is_empty() && r.policy == policy_id);
    d.heading(
        RECOVER,
        "A new device recovers Ana by her guardians (`identity.md#how-guardians-act`): \
         `recover` (op 6) alone in its entry, whose parent is the `set_recovery` \
         above, the policy it acts under (field 4). Field 1 is the new root \
         key, whole, from a new phrase; field 2 is empty, since a recovery \
         keeps no key (D80); field 3 is the new device's link key, to which \
         shares are sealed; field 5, the new phrase's recovery public key. It \
         is signed by the new root it names, SLH-DSA's `opt_rand` being the \
         first 16 bytes of `fixed(\"recovery recover signature\")`.",
    );
    d.input(
        "new phrase entropy",
        "the 32 bytes of the new phrase's 24 words",
        "recovery new phrase",
        &new_entropy,
    );
    d.hex(
        "new root key",
        "the new phrase's root: SLH-DSA-SHAKE-128s, then Ed25519",
        new_root.public_key(),
    );
    d.hex(
        "new root fingerprint",
        "`BLAKE3(BLAKE3(\"cardinal draft algorithm: root 1\") || root key)`",
        &new_root.fingerprint(),
    );
    d.value(
        "new recovery public key",
        "the hybrid key pair from the new phrase's recovery seed",
        &hybrid(new_recovery.public_key()),
    );
    d.value(
        "new device link key",
        "the hybrid key pair from the seed `fixed(\"recovery new device link\")`",
        &hybrid(new_link.public_key()),
    );
    d.record("signed object", "the entry", &recover.signed().to_record());
    d.hex("entry id", "its id", &recover.id());

    // The fingerprints: of the `recover`, and of the `set_recovery` above
    // as a change of policy.
    d.heading(
        FINGERPRINTS,
        "Five words from the BIP-39 English list: the first 55 bits of a \
         BLAKE3 digest, read most significant first as five 11-bit word \
         indexes (`identity.md#how-guardians-act`, steps 2 and the change of \
         policy). In each input a key is its bytes, a record its encoding, \
         an id its bytes (`crypto.md#derivations`). The `set_recovery` above \
         names the first guardians under a policy with none, so no guardian \
         is asked to read its change fingerprint; it is given to pin the \
         computation.",
    );
    let mut input = b"cardinal recovery fingerprint".to_vec();
    input.extend_from_slice(new_root.public_key());
    input.extend_from_slice(&new_link.public_key().encode());
    five_words(
        d,
        "recovery fingerprint",
        "\"cardinal recovery fingerprint\" || recover field 1, the new root key's \
         64 bytes || recover field 3, the link key's encoding",
        blake3::hash(&input).as_bytes(),
        &r.fingerprint(),
    );
    let policy = log.policy(&policy_id).unwrap();
    let mut input = b"cardinal change fingerprint".to_vec();
    input.extend_from_slice(&policy_id);
    for c in &policy.commitments {
        input.extend_from_slice(c);
    }
    five_words(
        d,
        "change fingerprint",
        "\"cardinal change fingerprint\" || the set_recovery's entry id || each \
         commitment of its field 1, in order",
        blake3::hash(&input).as_bytes(),
        &cardinald::guardians::change_fingerprint(&policy),
    );

    // The acts of guardians 1 and 2, each in its persona's own log, signed
    // by its root (D186): an `endorse` and a `confirm` of the `recover`,
    // revealing the guardian's position and salt, the `confirm` carrying
    // the guardian's share sealed to the recover's link key.
    d.heading(
        ACTS,
        "Guardians 1 and 2, the policy's threshold, act on the `recover` \
         above, each in its persona's own log and each act signed by the \
         persona's root (`identity.md#guardian-decisions`, D186): `endorse` \
         (op 7), its parent the persona's genesis, then `confirm` (op 8), its \
         parent the endorsement, each naming the guardian's position i and \
         salt i of the policy above. `keyed_hash(salt i, \"cardinal guardian\" \
         || id of the log the act is in)` is commitment i, so the acts are \
         guardian i's. The `confirm` carries in field 4 share i sealed to the \
         `recover`'s link key (field 3) with the context `\"recovery share\" || \
         Ana's identity id`. `opt_rand`: the first 16 bytes of \
         `fixed(\"guardian persona i endorse signature\")` and of \
         `fixed(\"guardian persona i confirm signature\")`.",
    );
    let mut acts = Vec::new();
    let mut persona_logs = Vec::new();
    for p in &personas[..ACTING] {
        let n = p.n;
        let pid = p.id();
        let salt = fixed32(&format!("guardian salt {n}"));
        let endorse = EntryBuilder::new(pid, &[pid])
            .op(IdentityOp::endorse(recover.id(), n as u64, salt))
            .sign(&Fixed(
                &p.root,
                &format!("guardian persona {n} endorse signature"),
            ))
            .unwrap();
        let share = Record::new()
            .with(1, shares[n - 1].x as u64)
            .with(2, &shares[n - 1].y[..]);
        let sealed_share = seal_as(
            &format!("guardian persona {n} share"),
            new_link.public_key(),
            &share.encode(),
            RECOVERY_SHARE_CONTEXT,
            &id,
        );
        let confirm = EntryBuilder::new(pid, &[endorse.id()])
            .op(IdentityOp::confirm(
                recover.id(),
                n as u64,
                salt,
                Some(&sealed_share.sealed),
            ))
            .sign(&Fixed(
                &p.root,
                &format!("guardian persona {n} confirm signature"),
            ))
            .unwrap();
        d.record(
            &format!("persona {n} endorse: signed object"),
            "the entry, its parent the persona's genesis",
            &endorse.signed().to_record(),
        );
        d.hex(
            &format!("persona {n} endorse: entry id"),
            "its id",
            &endorse.id(),
        );
        d.sealing(&sealed_share);
        d.record(
            &format!("persona {n} confirm: signed object"),
            "the entry, its parent the endorsement",
            &confirm.signed().to_record(),
        );
        d.hex(
            &format!("persona {n} confirm: entry id"),
            "its id",
            &confirm.id(),
        );
        let mut plog = IdentityLog::from_genesis(p.genesis.clone()).unwrap();
        plog.insert(endorse.clone()).unwrap();
        plog.insert(confirm.clone()).unwrap();
        persona_logs.push(plog);
        acts.push((endorse, confirm));
    }

    // The recovery in effect, over Ana's log and the two personas' logs,
    // and the guardian key from the two confirmations' shares.
    let others: Vec<&IdentityLog> = persona_logs.iter().collect();
    let st = with.evaluate(&others);
    assert!(st.in_effect.contains(&recover.id()));
    assert!(!st.frozen && !st.contested);
    assert_eq!(
        st.roots.keys().copied().collect::<Vec<_>>(),
        vec![new_root.fingerprint()]
    );
    assert!(st.keys.is_empty());
    assert_eq!(st.current_policies, vec![policy_id]);
    // the entries of Ana's log that are valid, in log order: a decision is
    // judged only as one, in effect or not, and is never valid
    // (`model/rules.md`, `badops`)
    let counting = with.dag().log_order_of(&st.valid);
    assert_eq!(counting, [a.genesis.id(), a.added.id(), a.rotated.id()]);
    // what the phone the recovery removed is sent (D296)
    let (sent, removals) = with.removal_past(&a.phone.key(), &others);
    let removal = (sent.iter().map(|e| e.id()).collect(), removals);
    let gs: Vec<Share> = acts
        .iter()
        .map(|(_, c)| {
            let pt = open(
                &new_link,
                &confirm_share(c).unwrap(),
                &context(RECOVERY_SHARE_CONTEXT, &id),
            )
            .unwrap();
            let r = Record::decode(&pt).unwrap();
            Share {
                x: r.uint(1).unwrap() as u8,
                y: zeroize::Zeroizing::new(r.bytes_n::<32>(2).unwrap()),
            }
        })
        .collect();
    let g = shamir::combine(&gs).unwrap();
    assert_eq!(*g, fixed32("guardian key g"));
    d.heading(
        APPROVED,
        "Ana's log, the four entries of identity.json (its sections The \
         genesis entry, Adding a device, A new encryption key and The admin \
         device's space key) with the `set_recovery` and the `recover` \
         above, evaluated with persona 1's and persona 2's logs, each its \
         genesis, endorsement and confirmation \
         (`identity.md#guardian-decisions`). The genesis policy is in effect, \
         and the `set_recovery` is approved by its signature, the genesis \
         root being that policy's controller, so it is in effect. Each \
         confirmation counts: it is valid in its persona's log over its own \
         causal past, signed by the persona's root, and its position and salt \
         open that position's commitment. Two distinct guardians meet the \
         threshold of 2, so the `recover` is approved, and, its policy being \
         in effect, in effect. The delay is waited by guardian software on \
         its own clock and is no part of this (`identity.md#how-guardians-act`). \
         As the reference service reads the result \
         (`identity.md#what-a-recovery-does`): the one root in effect is the \
         `recover`'s new root (below); no device or admin key is in effect, \
         since field 2 keeps none; the entries concurrent with the `recover`, \
         the admin device's space key listing of identity.json and the \
         objection below, are not valid; the identity is neither contested \
         nor frozen; the policy in effect and not replaced is the \
         `set_recovery` above (below); and the entries of Ana's log that \
         still count, the valid ones, are, in log order \
         (`identity.md#entries`), the genesis, the device added and the new \
         encryption key of identity.json, those in the `recover`'s causal \
         past (below). The `set_recovery` and the `recover` are not among \
         them: a guardian decision is judged only as a decision, in effect \
         or not, and is never a valid entry (`model/rules.md`: `badops` \
         holds of an entry that is a decision). The new device then opens the share in \
         each confirmation with the private half of its link key, the hybrid \
         key pair from the seed below, with the context `\"recovery share\" \
         || Ana's identity id`, and rebuilds `g` from the two, shares 1 and \
         2, by Lagrange interpolation at zero, as the section on Shamir does: \
         it is the published `g`, and the key pair from it opens the recovery \
         wrap to the guardian key, giving encryption key 2.",
    );
    d.input(
        "new device link seed",
        "the seed of the new device's link key, whose private half opens the shares",
        "recovery new device link",
        &new_link_seed,
    );
    d.hex(
        "root in effect",
        "the fingerprint of the one root in effect: the `recover`'s new root",
        &new_root.fingerprint(),
    );
    d.hex(
        "policy in effect",
        "the entry id of the policy in effect and not replaced: the `set_recovery` above",
        &policy_id,
    );
    d.value(
        "entries that count",
        "the ids of the entries of Ana's log valid after the recovery, a list \
         of byte strings in log order: identity.json's genesis, device added \
         and new encryption key",
        &Value::list(counting.iter().map(|e| Value::from(*e))),
    );
    d.hex(
        "g from the confirmations' shares",
        "the guardian key, rebuilt from the shares of persona 1's and persona 2's `confirm`",
        &g[..],
    );

    // Ana's admin device objects: it holds the old keys, and its entry is
    // concurrent with the `recover`.
    let object = EntryBuilder::new(id, &[policy_id])
        .op(IdentityOp::object(recover.id()))
        .sign(&Fixed(&a.admin.signing, "recovery object signature"))
        .unwrap();
    d.heading(
        OBJECT,
        "`object` (op 9) of the `recover` above, in Ana's log, signed by her \
         admin device, which an `object` needs (`identity.md#operations`: \
         admin or root of the identity): a device the person holds disagrees. \
         Its parent is the policy's entry, so it is concurrent with the \
         `recover`: valid while the recovery is not in effect, and not valid \
         once it is. ML-DSA's `rnd` is `fixed(\"recovery object signature\")`.",
    );
    d.record("signed object", "the entry", &object.signed().to_record());
    d.hex("entry id", "its id", &object.id());

    // Nodes: each a `create` op of the account or relationship profile.
    let named: Vec<([u8; 32], [u8; 32])> = personas
        .iter()
        .map(|p| (fixed32(&format!("guardian identity {}", p.n)), p.id()))
        .collect();
    let account = fixed32("account space id");
    let relationship = fixed32("recovery relationship space id");
    let helper = fixed32("invitation recovery helper");
    let p1 = &personas[0];
    d.heading(
        ACCOUNT_NODES,
        "Each a `create` (op 32, `state.md#operations`) under the root, as \
         the reference service writes it: field 1 the kind, 2 the parent \
         (the root, sixteen zero bytes), 3 the name, 4 the fields \
         (`profiles.md#account`). Only a folder, a file and a link have a \
         name, so each name is the empty text (`state.md#nodes`). The guardians node (kind 17), in Ana's account, names, for each \
         commitment of the policy above in order, the guardian's identity id \
         as their contact names it (`fixed(\"guardian identity i\")`) and \
         persona i. The persona node (kind 16), persona 1's, and the contact \
         (kind 1) are in guardian 1's and persona 1's accounts: the contact is \
         the recovery helper of invitation.json, recorded from its invitation, \
         whose field 9 is 32 zero bytes, so field 13 is the identity the \
         guardian named, Ana (`contact.md#invitations`); trusted, taking no \
         introductions, met by their invitation. The setting (kind 6) is the \
         guardian's word never to confirm the `recover` above.",
    );
    create(
        d,
        Profile::ACCOUNT,
        "guardians",
        "kind 17: field 1 the policy's entry id, field 2 `[{1: guardian, 2: persona}]`",
        &account::create_guardians(&policy_id, &named),
    );
    create(
        d,
        Profile::ACCOUNT,
        "persona",
        "kind 16: purpose `guardian`, persona 1's entropy and identity id, \
         and the identity it guards, Ana",
        &account::create_persona(account::GUARDIAN_PURPOSE, &p1.entropy, &p1.id(), Some(&id)),
    );
    create(
        d,
        Profile::ACCOUNT,
        "recovery contact",
        "kind 1, in the persona's account: the helper, an empty petname, the \
         relationship space `fixed(\"recovery relationship space id\")`, \
         fields 6 false and 7 true, met `{1: 1}`, and field 13 Ana's id",
        &account::create_contact_for(
            &helper,
            "",
            None,
            &relationship,
            account::Regard {
                trusted: true,
                introductions: false,
            },
            Some(&account::Met {
                how: account::MET_THEIR_INVITATION,
                ..Default::default()
            }),
            Some(&id),
        ),
    );
    let never = format!(
        "{}{}",
        cardinald::guardians::NEVER_SETTING,
        hex::encode(recover.id())
    );
    d.text(
        "never confirm: name",
        "the setting's name, `guardians: never confirm ` and the decision's id in lower-case hex",
        &never,
    );
    create(
        d,
        Profile::ACCOUNT,
        "never confirm",
        "kind 6: field 1 that name, field 2 true",
        &account::create_setting(&never, true),
    );

    d.heading(
        RELATIONSHIP_NODES,
        "Each a `create` under the root of a relationship space, of kinds 12 \
         to 17 (`profiles.md#guardians-and-recovery-normative`), each \
         author-owned (field 15 = 1) and with the empty name, as every node \
         but a folder, a file and a link (`state.md#nodes`). The account named is \
         `fixed(\"account space id\")`. The guardian request is Ana's to her \
         guardian; the guardian persona node, guardian 1's on accepting, \
         gives persona 1 and its log as of writing, its genesis; the \
         held copy, Ana's, names her account; held copy full is the \
         guardian's; then, in a recovery's relationship, the persona's held \
         copy names the account with field 2, its proposal names Ana, the \
         `recover`'s parents and policy, and a carried entry holds the \
         `recover`.",
    );
    create(
        d,
        Profile::RELATIONSHIP,
        "guardian request",
        "kind 13: field 15 alone",
        &relationship::create_guardian_request(),
    );
    create(
        d,
        Profile::RELATIONSHIP,
        "guardian persona",
        "kind 12: the persona's id and its log, a list of entries' encodings",
        &relationship::create_guardian_persona(&p1.id(), &[p1.genesis.encode()]),
    );
    create(
        d,
        Profile::RELATIONSHIP,
        "held copy",
        "kind 14: the account's space id",
        &relationship::create_held(&account),
    );
    create(
        d,
        Profile::RELATIONSHIP,
        "held copy full",
        "kind 15: the account's space id",
        &relationship::create_held_full(&account),
    );
    create(
        d,
        Profile::RELATIONSHIP,
        "held copy of the account",
        "kind 14 in a recovery's relationship: the account's space id, and \
         field 2 true, it is the account of the person recovered",
        &relationship::create_held_account(&account),
    );
    create(
        d,
        Profile::RELATIONSHIP,
        "recovery proposal",
        "kind 16: Ana's id, the parents `[policy entry id]`, the policy",
        &relationship::create_proposal(&id, &[policy_id], &policy_id),
    );
    create(
        d,
        Profile::RELATIONSHIP,
        "carried entry",
        "kind 17: Ana's id, and the `recover` entry's encoding",
        &relationship::create_carried(&id, &recover.encode()),
    );

    RecoveryMade {
        recover,
        acts,
        object,
        named,
        account,
        relationship,
        removal,
    }
}

/// Reads the recovery sections back, each value by this implementation's
/// own readers: the entries by logs, the fingerprints, the recovery in
/// effect over the guardians' logs, the shares by the new device's link
/// key and the guardian key from them, and the nodes by the account and
/// relationship readers over spaces that hold them.
fn check_recovery_sections(
    v: &Vectors,
    a: &Ana,
    log: &IdentityLog,
    policy: &cardinal_identity::guardians::Policy,
    personas: &[GuardianPersona],
    made: RecoveryMade,
) {
    let id = log.id();
    // the `recover`, by Ana's log holding the policy
    let recover = IdentityEntry::decode(&v.bytes(RECOVER, "signed object")).unwrap();
    assert_eq!(recover.id(), v.b32(RECOVER, "entry id"));
    assert_eq!(recover, made.recover);
    let mut ana = log.clone_for_vectors();
    ana.insert_bytes(&recover.encode()).unwrap();
    // held, signed by the new root it names, and, with no confirmation
    // here yet, not in effect
    assert!(ana.get(&recover.id()).is_some());
    assert_eq!(recover.signer(), v.b32(RECOVER, "new root fingerprint"));
    assert!(!ana.state().in_effect.contains(&recover.id()));
    let r = ana.recovery(&recover.id()).unwrap();
    let phrase = RecoveryPhrase::from_entropy(&v.b32(RECOVER, "new phrase entropy"));
    assert_eq!(
        &phrase.root_signing_key().public_key()[..],
        &v.bytes(RECOVER, "new root key")[..]
    );
    assert_eq!(r.root, v.b32(RECOVER, "new root fingerprint"));
    assert!(r.keep.is_empty());
    assert_eq!(r.policy, policy.entry);
    assert_eq!(
        r.link_key.as_ref().unwrap().encode(),
        v.bytes(RECOVER, "new device link key")
    );
    assert_eq!(
        r.fingerprint(),
        v.string(FINGERPRINTS, "recovery fingerprint: words")
    );
    assert!(cardinal_identity::guardians::same_fingerprint(
        v.string(FINGERPRINTS, "recovery fingerprint: words"),
        &r.fingerprint()
    ));
    assert_eq!(
        cardinald::guardians::change_fingerprint(policy),
        v.string(FINGERPRINTS, "change fingerprint: words")
    );

    // the acts: each valid in its persona's log, signed by its root, and
    // found by Ana's log as guardian i's
    let mut persona_logs = Vec::new();
    for (i, p) in personas[..ACTING].iter().enumerate() {
        let n = p.n;
        let genesis =
            IdentityEntry::decode(&v.bytes(PERSONAS, &format!("persona {n} genesis"))).unwrap();
        let mut plog = IdentityLog::from_genesis(genesis).unwrap();
        let root = v.b32(PERSONAS, &format!("persona {n} root fingerprint"));
        for (act, want) in [("endorse", &made.acts[i].0), ("confirm", &made.acts[i].1)] {
            let name = format!("persona {n} {act}");
            let e =
                IdentityEntry::decode(&v.bytes(ACTS, &format!("{name}: signed object"))).unwrap();
            assert_eq!(&e, want);
            assert_eq!(e.id(), v.b32(ACTS, &format!("{name}: entry id")));
            assert_eq!(e.signer(), root);
            plog.insert_bytes(&e.encode()).unwrap();
            assert!(plog.state().is_valid(&e.id()), "{name}");
        }
        persona_logs.push(plog);
    }
    let others: Vec<&IdentityLog> = persona_logs.iter().collect();
    let found = ana.acts(&recover.id(), policy, &others);
    assert_eq!(found.len(), 2 * ACTING);
    for (i, p) in persona_logs.iter().enumerate() {
        assert!(found
            .iter()
            .any(|f| f.guardian == p.id() && f.position == i as u64 + 1 && f.confirm));
    }
    assert_eq!(ana.confirmed_by(&recover.id(), policy, &others).len(), 2);

    // the recovery in effect over Ana's log and the two personas' logs,
    // read as the section says
    let st = ana.evaluate(&others);
    assert!(st.in_effect.contains(&recover.id()));
    assert!(st.in_effect.contains(&policy.entry));
    assert!(!st.frozen && !st.contested);
    assert_eq!(
        st.roots.keys().copied().collect::<Vec<_>>(),
        vec![v.b32(APPROVED, "root in effect")]
    );
    assert_eq!(
        v.b32(APPROVED, "root in effect"),
        v.b32(RECOVER, "new root fingerprint")
    );
    assert!(st.keys.is_empty());
    assert!(!st.is_valid(&a.listed.id()));
    // the entries that still count, in log order
    let pinned = cardinal_encoding::decode(&v.bytes(APPROVED, "entries that count")).unwrap();
    let pinned: Vec<[u8; 32]> = pinned
        .as_list()
        .unwrap()
        .iter()
        .map(|e| e.as_bytes().unwrap().try_into().unwrap())
        .collect();
    assert_eq!(pinned, ana.dag().log_order_of(&st.valid));
    assert_eq!(pinned, [a.genesis.id(), a.added.id(), a.rotated.id()]);
    assert!(pinned.iter().all(|e| !st.in_effect.contains(e)));
    assert_eq!(
        st.current_policies,
        vec![v.b32(APPROVED, "policy in effect")]
    );
    assert_eq!(
        v.b32(APPROVED, "policy in effect"),
        v.b32("The entry", "entry id")
    );
    // the same, with the guardians' entries held under Ana's label, as a
    // device holds them; the objection, concurrent, cancels nothing and is
    // not valid
    let mut held = ana.clone_for_vectors();
    for p in &persona_logs {
        for e in p.entries() {
            held.insert_any(e.clone()).unwrap();
        }
    }
    let object = IdentityEntry::decode(&v.bytes(OBJECT, "signed object")).unwrap();
    held.insert_bytes(&object.encode()).unwrap();
    let hst = held.state();
    assert!(hst.in_effect.contains(&recover.id()));
    assert!(!hst.is_valid(&object.id()));
    assert_eq!(
        hst.roots.keys().copied().collect::<Vec<_>>(),
        vec![v.b32(APPROVED, "root in effect")]
    );

    // `g` from the two confirmations' shares, opened by the new device's
    // link key from its seed
    let link = HybridKeyPair::from_seed(&v.b32(APPROVED, "new device link seed"));
    assert_eq!(
        link.public_key().encode(),
        v.bytes(RECOVER, "new device link key")
    );
    let mut got = Vec::new();
    for (i, p) in persona_logs.iter().enumerate() {
        let n = i + 1;
        let confirm = p
            .get(&v.b32(ACTS, &format!("persona {n} confirm: entry id")))
            .unwrap();
        let sealed = confirm_share(confirm).unwrap();
        assert_eq!(
            sealed.encode(),
            v.bytes(ACTS, &format!("guardian persona {n} share: sealed"))
        );
        let ctx = v.bytes(ACTS, &format!("guardian persona {n} share: context"));
        let pt = open(&link, &sealed, &ctx).unwrap();
        assert_eq!(
            &pt[..],
            &v.bytes(ACTS, &format!("guardian persona {n} share: plaintext"))[..]
        );
        assert_eq!(
            &pt[..],
            &v.bytes("The guardian key and its shares", &format!("share {n}"))[..]
        );
        let r = Record::decode(&pt).unwrap();
        assert_eq!(r.uint(1).unwrap(), n as u64);
        got.push(Share {
            x: r.uint(1).unwrap() as u8,
            y: zeroize::Zeroizing::new(r.bytes_n::<32>(2).unwrap()),
        });
    }
    let g = shamir::combine(&got).unwrap();
    assert_eq!(*g, v.b32(APPROVED, "g from the confirmations' shares"));
    assert_eq!(*g, v.b32("The guardian key and its shares", "g"));
    // and the node's own path: the guardian key from the acts held under
    // Ana's label, which opens the recovery wrap to encryption key 2
    let gk = held.rebuild_guardian_key(&r, &link).unwrap();
    assert_eq!(
        gk.public_key().encode(),
        v.bytes("The guardian key and its shares", "guardian public key")
    );
    let enc = held.open_with_guardian_key(&gk, &policy.entry).unwrap();
    assert_eq!(enc.public_key(), a.enc2.public_key());

    // the objection: valid in Ana's log beside the `recover` not yet in
    // effect
    assert_eq!(object, made.object);
    assert_eq!(object.id(), v.b32(OBJECT, "entry id"));
    assert_eq!(object.signer(), a.admin.key());
    ana.insert_bytes(&object.encode()).unwrap();
    assert!(ana.state().is_valid(&object.id()));

    // the nodes, written into spaces and read by the profiles' readers
    let p1 = &personas[0];
    // each with the empty name, as only a folder, a file and a link have
    // a name (D264)
    let op = |h: &str, name: &str| {
        let r = Record::decode(&v.bytes(h, name)).unwrap();
        assert_eq!(r.text(3).unwrap(), "", "{name}");
        SpaceOp::from_record(r)
    };
    let (mut acc, _) = Space::create(
        Profile::ACCOUNT,
        &a.log,
        &a.admin.space,
        &[a.enc2.public_key()],
        Some(SPACE_TIME),
    )
    .unwrap();
    let ops = ["guardians", "persona", "recovery contact", "never confirm"]
        .iter()
        .map(|n| op(ACCOUNT_NODES, n))
        .collect();
    let (e, _) = acc
        .write_entry(&a.log, &a.admin.space, ops, Some(SPACE_TIME + 1000))
        .unwrap();
    assert!(acc.state().is_accepted(&e));
    let st = acc.state();
    let g = account::guardians_named(st);
    assert_eq!(g.len(), 1);
    assert_eq!(g[0].policy, policy.entry);
    assert_eq!(g[0].named, made.named);
    for (i, (_, persona)) in g[0].named.iter().enumerate() {
        assert_eq!(*persona, v.b32(PERSONAS, &format!("persona {}", i + 1)));
    }
    let p = account::personas(st);
    assert_eq!(p.len(), 1);
    assert_eq!(p[0].purpose, account::GUARDIAN_PURPOSE);
    assert_eq!(p[0].entropy, v.b32(PERSONAS, "persona 1 entropy"));
    assert_eq!(p[0].identity, v.b32(PERSONAS, "persona 1"));
    assert_eq!(p[0].for_identity, Some(id));
    assert!(!p[0].burned);
    let c = account::contacts(st);
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].identity, fixed32("invitation recovery helper"));
    assert_eq!(c[0].recovery_of, Some(id));
    assert_eq!(c[0].space, made.relationship);
    assert!(c[0].regard.trusted && !c[0].regard.introductions);
    assert_eq!(
        c[0].met.as_ref().map(|m| m.how),
        Some(account::MET_THEIR_INVITATION)
    );
    let name = v.string(ACCOUNT_NODES, "never confirm: name");
    assert_eq!(
        name,
        format!("guardians: never confirm {}", hex::encode(recover.id()))
    );
    assert!(account::settings(st)
        .iter()
        .any(|(n, val)| n == name && val.as_bool() == Some(true)));

    let (mut rel, _) = Space::create_with(
        Profile::RELATIONSHIP,
        &a.log,
        &a.admin.space,
        &[a.enc2.public_key()],
        relationship::genesis_ops(id, made.named[0].0),
        Some(SPACE_TIME),
    )
    .unwrap();
    let ops = [
        "guardian request",
        "guardian persona",
        "held copy",
        "held copy full",
        "held copy of the account",
        "recovery proposal",
        "carried entry",
    ]
    .iter()
    .map(|n| op(RELATIONSHIP_NODES, n))
    .collect();
    let (e, _) = rel
        .write_entry(&a.log, &a.admin.space, ops, Some(SPACE_TIME + 1000))
        .unwrap();
    assert!(rel.state().is_accepted(&e));
    assert_eq!(relationship::guardian_requests(&rel).len(), 1);
    let gp = relationship::guardian_personas(&rel);
    assert_eq!(gp.len(), 1);
    assert_eq!(gp[0].persona, p1.id());
    assert_eq!(gp[0].log, vec![p1.genesis.encode()]);
    let held = relationship::held(&rel);
    assert_eq!(held, vec![(id, made.account), (id, made.account)]);
    assert_eq!(relationship::held_account(&rel, &id), Some(made.account));
    assert_eq!(relationship::held_full(&rel), vec![(id, made.account)]);
    let pr = relationship::proposals(&rel);
    assert_eq!(pr.len(), 1);
    assert_eq!(
        (pr[0].identity, pr[0].parents.clone(), pr[0].policy),
        (id, vec![policy.entry], policy.entry)
    );
    let ca = relationship::carried(&rel);
    assert_eq!(ca.len(), 1);
    assert_eq!(ca[0].identity, id);
    assert_eq!(ca[0].entry, recover.encode());
}

/// A log is not `Clone`: the same entries again, for a test that adds one.
trait CloneForVectors {
    fn clone_for_vectors(&self) -> IdentityLog;
}

impl CloneForVectors for IdentityLog {
    fn clone_for_vectors(&self) -> IdentityLog {
        let g = self.get(&self.id()).unwrap().clone();
        let mut log = IdentityLog::from_genesis(g).unwrap();
        for e in self.entries() {
            let _ = log.insert(e.clone());
        }
        log
    }
}

// ---- a space --------------------------------------------------------------

const SPACE_TIME: u64 = 1_765_000_000_000;

/// Ana's files space, opened from its sealed genesis; the sealed genesis;
/// the wrap of its epoch key; and that key.
fn files_space(a: &Ana) -> (Space, SealedEntry, Sealing, EpochKey) {
    let epoch = EpochKey::from_bytes(fixed32("space epoch key"));
    let wrap = seal_as(
        "epoch wrap",
        a.enc2.public_key(),
        epoch.bytes(),
        SPACE_KEY_CONTEXT,
        &epoch.id(),
    );
    let head = cardinal_space::space::author_head(&a.log, &a.admin.space_key());
    let g = SpaceEntryBuilder::genesis(a.log.id(), head, epoch.id())
        .op(SpaceOp::start(Profile::FILES))
        .op(SpaceOp::add_member(a.log.id(), OWNER))
        .wraps(std::slice::from_ref(&wrap.sealed))
        .member_keys([cardinal_space::entry::key_mark(a.enc2.public_key())])
        .time(SPACE_TIME)
        .sign(&a.admin.space)
        .unwrap();
    let sealed = SealedEntry::seal(&g, &epoch, Some(vec![wrap.sealed.clone()])).unwrap();
    let space = Space::open_genesis(&sealed, &[&a.enc2], Some(a.log.state())).unwrap();
    (space, sealed, wrap, epoch)
}

#[test]
fn a_sealed_space_entry() {
    let a = ana();
    let (mut space, sealed, wrap, epoch) = files_space(&a);
    assert!(space.validity().is_valid(&space.id()));
    // a folder made in it, sealed under the same epoch, with no wraps
    let g = space.entry(&space.id()).unwrap().clone();
    let e = SpaceEntryBuilder::new(
        space.id(),
        &[space.id()],
        a.log.id(),
        g.author_head(),
        epoch.id(),
    )
    .op(SpaceOp::create(
        NodeKind::Uint(1),
        ROOT,
        "Photos",
        Record::new(),
    ))
    .time(SPACE_TIME + 1000)
    .sign(&a.admin.space)
    .unwrap();
    let sealed2 = SealedEntry::seal(&e, &epoch, None).unwrap();
    space
        .receive(SealedEntry::decode(&sealed2.encode()).unwrap(), &[])
        .unwrap();
    assert!(space.validity().is_valid(&e.id()));
    let made = space.state().children(&ROOT);
    assert!(made.iter().any(|n| n.name == "Photos"), "{made:?}");
    // a checkpoint on the folder (`state.md#checkpoints`): the state root,
    // and the state blob, one chunk sealed under the epoch the entry is
    // written under
    let state = space.state().canonical();
    let canonical = state.encode();
    let root = *blake3::hash(&canonical).as_bytes();
    let secret = ConvergenceSecret::from_epoch_key(epoch.bytes());
    let chunks = MemStore::new();
    let blob = cardinal_blob::encode_bytes(&canonical, &secret, &chunks).unwrap();
    assert_eq!(blob.levels, 0, "one chunk");
    let chunk = chunks.get(&blob.id).unwrap().unwrap();
    let cp = SpaceEntryBuilder::new(
        space.id(),
        &[e.id()],
        a.log.id(),
        g.author_head(),
        epoch.id(),
    )
    .op(SpaceOp::checkpoint_with_state(
        &[e.id()],
        root,
        &blob.to_record(),
    ))
    .time(SPACE_TIME + 2000)
    .sign(&a.admin.space)
    .unwrap();
    let sealed3 = SealedEntry::seal(&cp, &epoch, None).unwrap();
    space
        .receive(SealedEntry::decode(&sealed3.encode()).unwrap(), &[])
        .unwrap();
    assert!(space.validity().is_valid(&cp.id()));
    assert_eq!(
        space.check_checkpoint(&cp.id()),
        cardinal_space::Checked::Holds
    );

    let mut d = Doc::new(
        "space.json",
        "a sealed space entry and an epoch's wraps",
        "Ana's admin device makes a files space ([spaces.md](../spec/spaces.md#entries-and-sealed-entries)): \
         a genesis naming her as owner, which distributes epoch 0's key by \
         one wrap to her encryption key 2, an entry making a folder, and a \
         checkpoint on it that gives its state blob. The wrap is broken down in [keys.json](keys.json), under \"An epoch's \
         wrap\".",
    );
    d.heading("The epoch", "");
    d.input(
        "epoch key",
        "epoch 0's key",
        "space epoch key",
        epoch.bytes(),
    );
    d.hex(
        "epoch id",
        "the first 16 bytes of `derive(\"epoch id\", epoch key)`",
        &epoch.id(),
    );
    d.hex(
        "entry key",
        "`derive(\"entry key\", epoch key)`",
        &epoch.entry_key()[..],
    );
    d.heading(
        "The genesis",
        "Ops: `start` of the files profile (2), whose protocol record, in \
         field 5, names the zero base and space suite 1 by its draft name, \
         `BLAKE3(\"cardinal draft space suite: 1\")`; `add_member` of Ana as \
         owner (3). Time 1765000000000 ms. Field 8 is the hash of the wraps \
         list as the sealed entry carries it.",
    );
    d.record("inner record", "the space entry", g.record());
    d.record(
        "signed object",
        "what is sealed",
        &g.try_signed().unwrap().to_record(),
    );
    d.hex("space id", "the genesis's entry id", &space.id());
    d.record(
        "sealed entry",
        "`{0: 3, 1: epoch id, 2: nonce, 3: ciphertext, 4: wraps}`",
        &Record::decode(&sealed.encode()).unwrap(),
    );
    d.hex("sealed id", "`BLAKE3` of its encoding", &sealed.sealed_id());
    d.heading(
        "A folder",
        "Op: `create` of a folder (files kind 1) named `Photos` under the \
         root. Time 1765000001000 ms. No wraps, so no field 4 or 8.",
    );
    d.record(
        "signed object",
        "what is sealed",
        &e.try_signed().unwrap().to_record(),
    );
    d.hex("entry id", "its id", &e.id());
    d.record(
        "sealed entry",
        "as stored",
        &Record::decode(&sealed2.encode()).unwrap(),
    );
    d.hex(
        "sealed id",
        "`BLAKE3` of its encoding",
        &sealed2.sealed_id(),
    );
    d.heading(
        "A checkpoint",
        "Op: `checkpoint` (37, [state.md](../spec/state.md#checkpoints)) of \
         the state after the folder, on the folder's entry: field 1, the \
         frontier, is that entry's id, as the entry's parents are; field 2, \
         the state root, is `BLAKE3` of the canonical state's encoding; \
         field 3, the state blob, is a reference to one blob of that \
         encoding, here one chunk, sealed with the convergence secret of \
         epoch 0, the epoch the checkpoint's own entry is written under \
         ([blobs.md](../spec/blobs.md#encryption)). A reader checks the \
         blob against field 2. Time 1765000002000 ms. No wraps.",
    );
    d.record(
        "canonical state",
        "the state at the frontier, `{0: 13, 1: node records}`",
        &state,
    );
    d.hex(
        "state root",
        "`BLAKE3` of the canonical state's encoding",
        &root,
    );
    d.hex(
        "convergence secret",
        "`derive(\"convergence\", epoch key)`",
        secret.as_bytes(),
    );
    d.hex(
        "chunk",
        "the canonical state's encoding, encrypted as a chunk",
        &chunk,
    );
    d.record(
        "state blob",
        "field 3: `{1: chunk id, 2: chunk key, 3: size, 4: levels}`",
        &blob.to_record(),
    );
    d.record(
        "signed object",
        "what is sealed",
        &cp.try_signed().unwrap().to_record(),
    );
    d.hex("entry id", "its id", &cp.id());
    d.record(
        "sealed entry",
        "as stored",
        &Record::decode(&sealed3.encode()).unwrap(),
    );
    d.hex(
        "sealed id",
        "`BLAKE3` of its encoding",
        &sealed3.sealed_id(),
    );
    assert_eq!(sealed.wraps(), Some(std::slice::from_ref(&wrap.sealed)));

    // A genesis of a base this software does not know, under another
    // suite: opened from its sealed entry, held unjudged (D118), and known
    // by the id the base's rule gives over whatever keys it names.
    let held_epoch = EpochKey::from_bytes(fixed32("held space epoch key"));
    let held_wrap = seal_as(
        "held epoch wrap",
        a.enc2.public_key(),
        held_epoch.bytes(),
        SPACE_KEY_CONTEXT,
        &held_epoch.id(),
    );
    let start = Record::new()
        .with(0, 1u32)
        // the files profile, 2
        .with(1, 2u32)
        .with(5, Record::new().with(1, fixed32(HELD_BASE)));
    let shape = SpaceEntryBuilder::genesis(a.log.id(), g.author_head(), held_epoch.id())
        .op(SpaceOp::from_record(start))
        .op(SpaceOp::add_member(a.log.id(), OWNER))
        .wraps(std::slice::from_ref(&held_wrap.sealed))
        .time(SPACE_TIME)
        .sign(&a.admin.space)
        .unwrap();
    let held = held_genesis(shape.try_signed().unwrap().inner().clone());
    let held_sealed = SealedEntry::seal_bytes(
        held.signed.encode(),
        &held_epoch,
        Some(vec![held_wrap.sealed.clone()]),
    )
    .unwrap();
    let (id, base) = held_sealed
        .held_genesis(&cardinal_space::Keyring::new(), &[&a.enc2])
        .unwrap();
    assert_eq!((id, base), (held.id, HeldFor::Base(held.base)));
    d.heading(
        "A genesis held unjudged",
        "A files space genesis whose `start` names a base this software does \
         not know, signed under another suite: a key of 1,312 bytes and a \
         signature of 2,420, as in [identity.json](identity.json). A member \
         opens its sealed entry as this base says, reads the base, and holds \
         the space unjudged (D118), knowing it by its id, `BLAKE3({1: body, \
         2: keys})` over the keys' bytes whatever their length. Time \
         1765000000000 ms; one wrap of its epoch key to Ana's encryption key \
         2.",
    );
    d.input(
        "epoch key",
        "its epoch's key",
        "held space epoch key",
        held_epoch.bytes(),
    );
    d.hex("epoch id", "its epoch's id", &held_epoch.id());
    d.input("base", "the base it names", HELD_BASE, &held.base);
    d.input("key", "the signature record's key", HELD_KEY, &held.key);
    d.input(
        "signature",
        "the signature record's signature",
        HELD_SIGNATURE,
        &held.signature,
    );
    d.record("inner record", "the space entry", &held.body);
    d.record("signed object", "what is sealed", &held.signed);
    d.record(
        "id input",
        "`{1: body, 2: keys}`, whose `BLAKE3` is the id",
        &held.id_input,
    );
    d.hex("space id", "the id of the genesis", &held.id);
    d.sealing(&held_wrap);
    d.record(
        "sealed entry",
        "as stored",
        &Record::decode(&held_sealed.encode()).unwrap(),
    );

    // Refused: sealed again by a member who holds the epoch's key, so that
    // each opens and its signature is good (`spaces.md#entries-and-sealed-entries`)
    d.heading(
        "Refused",
        "Sealed entries a member MUST reject. Each is sealed under epoch 0's \
         key, so it opens, to the signed object of the entry named, whose \
         signature is good.",
    );
    let folder = Record::decode(&sealed2.encode()).unwrap();
    let wrong_nonce = fixed("another nonce", 24);
    let plain = e.try_signed().unwrap().encode();
    let aad = folder
        .without(&[2, 3])
        .with(2, wrong_nonce.clone())
        .encode();
    let ciphertext = cardinal_crypto::aead::xchacha20poly1305_encrypt(
        &epoch.entry_key(),
        &wrong_nonce.clone().try_into().unwrap(),
        &aad,
        &plain,
    );
    let refused = folder
        .without(&[2, 3])
        .with(2, wrong_nonce)
        .with(3, ciphertext);
    d.refused(
        "the folder under another nonce",
        "the nonce is `fixed(\"another nonce\")`, not the one derived from \
         what the entry opens to",
        &refused.encode(),
    );
    let other_wrap = seal_as(
        "another epoch wrap",
        a.enc2.public_key(),
        epoch.bytes(),
        SPACE_KEY_CONTEXT,
        &epoch.id(),
    );
    let genesis = Record::decode(&sealed.encode()).unwrap();
    let rewrapped = |wraps: Vec<Value>| genesis.without(&[4]).with(4, Value::list(wraps));
    d.refused(
        "the genesis with another wrap",
        "field 4 holds another good wrap of the same key to the same member, \
         whose hash is not inner field 8",
        &rewrapped(vec![Value::Record(other_wrap.sealed.to_record())]).encode(),
    );
    d.refused(
        "the genesis with a wrap added",
        "field 4 holds the wrap it had and one more",
        &rewrapped(vec![
            Value::Record(wrap.sealed.to_record()),
            Value::Record(other_wrap.sealed.to_record()),
        ])
        .encode(),
    );
    d.refused(
        "the folder with a wrap added",
        "a field 4, where the entry has no inner field 8",
        &folder
            .clone()
            .with(4, Value::list([Value::Record(wrap.sealed.to_record())]))
            .encode(),
    );

    // read back: the genesis opens to the space, which takes the folder;
    // the held genesis opens to its base and id
    let v = d.check();
    let h = "The genesis";
    let sealed = SealedEntry::decode(&v.bytes(h, "sealed entry")).unwrap();
    assert_eq!(sealed.sealed_id(), v.b32(h, "sealed id"));
    let mut again = Space::open_genesis(&sealed, &[&a.enc2], Some(a.log.state())).unwrap();
    assert_eq!(again.id(), v.b32(h, "space id"));
    let folder = SealedEntry::decode(&v.bytes("A folder", "sealed entry")).unwrap();
    assert_eq!(folder.sealed_id(), v.b32("A folder", "sealed id"));
    // before the entries themselves come, so that nothing else refuses them
    let refused = v.refused("Refused");
    assert_eq!(refused.len(), 4);
    for (name, bytes) in refused {
        let s = SealedEntry::decode(&bytes).unwrap();
        let got = s.open_with(&EpochKey::from_bytes(v.b32("The epoch", "epoch key")));
        assert!(
            matches!(got, Err(cardinal_space::Error::Mismatch(_))),
            "{name}: {got:?}"
        );
        assert!(again.receive(s.clone(), &[&a.enc2]).is_err(), "{name}");
        assert!(
            Space::open_genesis(&s, &[&a.enc2], Some(a.log.state())).is_err(),
            "{name}"
        );
    }
    again.receive(folder, &[]).unwrap();
    assert!(again.validity().is_valid(&v.b32("A folder", "entry id")));
    // the checkpoint holds, and its state blob opens to the state its root
    // names, from which Ana's other device starts as a light holder
    let h = "A checkpoint";
    let cp = SealedEntry::decode(&v.bytes(h, "sealed entry")).unwrap();
    assert_eq!(cp.sealed_id(), v.b32(h, "sealed id"));
    again.receive(cp, &[]).unwrap();
    let cp = v.b32(h, "entry id");
    assert!(again.validity().is_valid(&cp));
    assert_eq!(again.check_checkpoint(&cp), cardinal_space::Checked::Holds);
    let reference = cardinal_blob::BlobRef::from_record(&again.checkpoint_blob(&cp).unwrap());
    let reference = reference.unwrap();
    assert_eq!(reference.to_record().encode(), v.bytes(h, "state blob"));
    let chunk = v.bytes(h, "chunk");
    assert_eq!(&reference.id, blake3::hash(&chunk).as_bytes());
    let opened = cardinal_blob::convergent::decrypt(&reference.key, &chunk).unwrap();
    assert_eq!(opened, v.bytes(h, "canonical state"));
    assert_eq!(blake3::hash(&opened).as_bytes(), &v.b32(h, "state root"));
    let secret = ConvergenceSecret::from_epoch_key(&v.b32("The epoch", "epoch key"));
    assert_eq!(secret.as_bytes(), &v.b32(h, "convergence secret"));
    assert_eq!(secret.key_of(&opened), reference.key);
    let state = again.state().canonical();
    again.go_light_from(&a.log.id(), &cp, &opened).unwrap();
    assert_eq!(again.state().canonical(), state);
    let epoch_back = EpochKey::from_bytes(v.b32("The epoch", "epoch key"));
    assert_eq!(&epoch_back.id()[..], &v.bytes("The epoch", "epoch id")[..]);
    let h = "A genesis held unjudged";
    let held_back = SealedEntry::decode(&v.bytes(h, "sealed entry")).unwrap();
    let ring = cardinal_space::Keyring::new();
    assert_eq!(
        held_back.held_genesis(&ring, &[&a.enc2]),
        Some((v.b32(h, "space id"), HeldFor::Base(v.b32(h, "base"))))
    );
    assert!(matches!(
        held_back.open(&ring, &[&a.enc2]),
        Err(cardinal_space::Error::UnknownBase(b)) if b == v.b32(h, "base")
    ));
    assert_eq!(
        &blake3::hash(&v.bytes(h, "id input")).as_bytes()[..],
        &v.bytes(h, "space id")[..]
    );
}

// ---- an invitation, a grant -------------------------------------------------

#[test]
fn an_invitation() {
    let a = ana();
    let at: SocketAddr = "192.0.2.7:7171".parse().unwrap();
    let plain = Invitation {
        inviter: a.log.id(),
        responder_static: *a.admin.link.public_key().x25519(),
        endpoint: Some(EndpointAddr::new(CarrierKind::Udp, at)),
        secret: fixed("invitation secret", 16).try_into().unwrap(),
        name: Some("Ana".into()),
        for_identity: None,
        recovery_of: None,
        restore: false,
        through: None,
        also: Vec::new(),
    };
    let helper = Invitation {
        inviter: fixed32("invitation recovery helper"),
        responder_static: *a.phone.link.public_key().x25519(),
        endpoint: Some(EndpointAddr::new(CarrierKind::Udp, at)),
        secret: fixed("invitation helper secret", 16).try_into().unwrap(),
        name: None,
        for_identity: None,
        recovery_of: Some([0; 32]),
        restore: false,
        through: None,
        also: Vec::new(),
    };
    let help = Invitation {
        inviter: a.log.id(),
        responder_static: *a.admin.link.public_key().x25519(),
        endpoint: Some(EndpointAddr::new(CarrierKind::Udp, at)),
        secret: fixed("invitation help secret", 16).try_into().unwrap(),
        name: Some("Ana".into()),
        for_identity: Some(fixed32("invitation helped person")),
        recovery_of: None,
        restore: true,
        through: None,
        also: Vec::new(),
    };
    let away = {
        let host: SocketAddr = "198.51.100.4:7172".parse().unwrap();
        let v6: SocketAddr = "[2001:db8::4]:7172".parse().unwrap();
        [host, v6].map(|a| EndpointAddr::new(CarrierKind::Udp, a))
    };
    let far = Invitation {
        endpoint: None,
        secret: fixed("invitation far help secret", 16).try_into().unwrap(),
        through: Some(Through {
            endpoints: away.to_vec(),
            host: fixed32("invitation host static key"),
            token: fixed("invitation host token", 16).try_into().unwrap(),
        }),
        ..help.clone()
    };
    let passed_on = Invitation {
        secret: fixed("invitation far secret", 16).try_into().unwrap(),
        through: far.through.clone(),
        ..plain.clone()
    };
    let house = {
        let inside: SocketAddr = "192.168.1.7:7171".parse().unwrap();
        Invitation {
            secret: fixed("invitation house secret", 16).try_into().unwrap(),
            also: vec![EndpointAddr::new(CarrierKind::Udp, inside)],
            ..plain.clone()
        }
    };
    for inv in [&plain, &helper, &help, &far, &passed_on, &house] {
        assert_eq!(&Invitation::from_text(&inv.to_text()).unwrap(), inv);
        assert_eq!(&Invitation::from_record(&inv.to_record()).unwrap(), inv);
        // field 6 is retired: never written (D125)
        assert!(!inv.to_record().contains(6));
    }
    let mut d = Doc::new(
        "invitation.json",
        "invitations",
        "Six invitations ([contact.md](../spec/contact.md#invitations)), each \
         as its record and as its text form. An invitation is used once \
         (D125): field 6 is retired and never written.",
    );
    d.heading(
        "Ana's invitation",
        "Naming her admin device's X25519 key and UDP endpoint 192.0.2.7 \
         port 7171, with the secret `fixed(\"invitation secret\")`, 16 bytes, \
         and the name she suggests, `Ana`.",
    );
    d.record("record", "the invitation", &plain.to_record());
    d.text(
        "text form",
        "`cardinal:` and the unpadded lower-case base32 of the record",
        &plain.to_text(),
    );
    d.heading(
        "A recovery helper's invitation",
        "A new device that does not yet know whom it recovers puts 32 zero \
         bytes in field 9, `recovery of`. Its inviter is the helper's \
         identity, `fixed(\"invitation recovery helper\")`, and its secret \
         `fixed(\"invitation helper secret\")`, 16 bytes.",
    );
    d.record("record", "the invitation", &helper.to_record());
    d.text("text form", "as above", &helper.to_text());
    d.heading(
        "A contact's help",
        "Ana helps a contact who has lost every device: field 10, `restore`, \
         is true, and field 8 names the contact, \
         `fixed(\"invitation helped person\")`. Her device, endpoint and name \
         are as above, and the secret is `fixed(\"invitation help secret\")`, \
         16 bytes.",
    );
    d.record("record", "the invitation", &help.to_record());
    d.text("text form", "as above", &help.to_text());
    d.heading(
        "A contact's help from far away",
        "As the help above, but Ana's device has no address anyone nearby can \
         use, so field 3 is left out, and field 11, `through`, names a host \
         that passes the session on: at UDP 198.51.100.4 port 7172 and \
         2001:db8::4 port 7172, with the static key \
         `fixed(\"invitation host static key\")` and the token \
         `fixed(\"invitation host token\")`, 16 bytes. The secret is \
         `fixed(\"invitation far help secret\")`, 16 bytes.",
    );
    d.record("record", "the invitation", &far.to_record());
    d.text("text form", "as above", &far.to_text());
    d.heading(
        "Ana's invitation, from far away",
        "As her invitation above, which stands beside a friend's host that \
         passes on whoever comes from far away \
         ([contact.md](../spec/contact.md#an-invitation-used-from-far-away)): \
         field 11, `through`, as in the help from far away. The secret is \
         `fixed(\"invitation far secret\")`, 16 bytes.",
    );
    d.record("record", "the invitation", &passed_on.to_record());
    d.text("text form", "as above", &passed_on.to_text());
    d.heading(
        "Ana's invitation, with the address inside her house",
        "As her invitation above, with field 12, `also`: the same device at \
         UDP 192.168.1.7 port 7171, for someone behind the same router \
         ([contact.md](../spec/contact.md#invitations)). The secret is \
         `fixed(\"invitation house secret\")`, 16 bytes.",
    );
    d.record("record", "the invitation", &house.to_record());
    d.text("text form", "as above", &house.to_text());

    // read back: each record and its text form, to the same invitation
    let v = d.check();
    for (h, inv) in [
        ("Ana's invitation", &plain),
        ("A recovery helper's invitation", &helper),
        ("A contact's help", &help),
        ("A contact's help from far away", &far),
        ("Ana's invitation, from far away", &passed_on),
        (
            "Ana's invitation, with the address inside her house",
            &house,
        ),
    ] {
        let r = Record::decode(&v.bytes(h, "record")).unwrap();
        assert_eq!(&Invitation::from_record(&r).unwrap(), inv, "{h}");
        assert_eq!(
            &Invitation::from_text(v.string(h, "text form")).unwrap(),
            inv,
            "{h}"
        );
    }
}

#[test]
fn a_grant() {
    let a = ana();
    let (grant, bytes, host_device) = the_grant(&a);
    let whole = |_: &[u8; 32]| Some((Algorithm::MlDsa44, host_device.public_key().to_vec()));
    let (read, signer) = Grant::open(&bytes, whole).unwrap();
    assert_eq!(read, grant);
    assert_eq!(signer, host_device.fingerprint());
    let mut d = Doc::new(
        "grant.json",
        "a grant",
        "A host grants Ana a mailbox, rendezvous and relay \
         ([hosts.md](../spec/hosts.md#grants)): field 3 names these roles, \
         3, 4 and 5. Thirty days' retention, no storage limit (field 5 left \
         out), a quota of 1000 envelopes outstanding, 5000 deposits a day \
         and 50,000,000 relay bytes a day for each token, one UDP endpoint, \
         and the serving device's link key. Signed by a device key of the \
         host, ML-DSA-44 under `cardinal 2 object` over its id, `rnd = \
         fixed(\"grant signature\")`; its signature record names the key by \
         fingerprint, and a verifier finds the whole key in the host's log.",
    );
    d.heading("The grant", "");
    d.input(
        "host identity",
        "the host's identity id",
        "grant host identity",
        &grant.host,
    );
    d.hex("served identity", "Ana's identity id", &grant.served);
    d.hex(
        "host device key",
        "ML-DSA-44, from the seed `ξ = fixed(\"grant host device\")`",
        host_device.public_key(),
    );
    d.hex(
        "host device fingerprint",
        "its fingerprint",
        &host_device.fingerprint(),
    );
    d.value(
        "host link key",
        "from the seed `fixed(\"grant host link\")`",
        &hybrid(&grant.link_key),
    );
    let o = cardinal_encoding::SignedObject::decode(&bytes).unwrap();
    d.record("body", "the grant", o.inner());
    d.record("signed object", "as given", &o.to_record());
    d.hex("grant id", "the signed object's id", &o.id());

    // read back: the signed object opens to the grant, by the host's key
    let v = d.check();
    let h = "The grant";
    let signed = v.bytes(h, "signed object");
    let key = v.bytes(h, "host device key");
    let (read, signer) = Grant::open(&signed, |_| Some((Algorithm::MlDsa44, key.clone()))).unwrap();
    assert_eq!(read, grant);
    assert_eq!(signer, v.b32(h, "host device fingerprint"));
    let o = cardinal_encoding::SignedObject::decode(&signed).unwrap();
    assert_eq!(o.id(), v.b32(h, "grant id"));
    assert_eq!(o.inner().encode(), v.bytes(h, "body"));
}

// ---- the identity suite's signatures --------------------------------------

/// `signatures.json`: ML-DSA-44 (a key from its seed, a hedged signature
/// with `rnd` fixed and a context, what it signs), a root from a phrase
/// (SLH-DSA-SHAKE-128s and Ed25519, `opt_rand` fixed), fingerprints and
/// algorithm ids, weak keys refused, and the context strings
/// (`crypto.md#the-identity-suite`, `algorithms/ml-dsa-44.md`,
/// `algorithms/root-1.md`).
#[test]
fn identity_suite_signatures() {
    use cardinal_crypto::suite::{prefixed, OBJECT_CONTEXT, RESTORE_CONTEXT};
    let mut d = Doc::new(
        "signatures.json",
        "the identity suite's signatures",
        "ML-DSA-44 device and admin keys and hybrid roots \
         ([crypto.md](../spec/crypto.md#the-identity-suite)). A key pair \
         is made from its seed by `ML-DSA.KeyGen_internal`, and signs in \
         the pure form through `ML-DSA.Sign_internal` with `rnd` fixed, \
         over `M' = 0 || len(ctx) || ctx || M`. A root is 80 bytes of \
         `derive(\"root key\", entropy)`: SLH-DSA-SHAKE-128s from the first \
         48 (`SK.seed`, `SK.prf`, `PK.seed`) through `slh_keygen_internal`, \
         and Ed25519 from the last 32; it signs `M'` with both, SLH-DSA \
         through `slh_sign_internal` with `opt_rand` fixed. A fingerprint \
         is `BLAKE3(algorithm id || key)`; an algorithm id, until the \
         freeze, `BLAKE3(\"cardinal draft algorithm: \" || name)`. Weak keys \
         sign nothing and are refused wherever named.",
    );
    // ML-DSA-44
    d.heading("ML-DSA-44", "");
    let seed = fixed32("ml-dsa-44 seed");
    let key = DeviceKey::from_seed(&seed);
    d.input("seed", "the seed `ξ`", "ml-dsa-44 seed", &seed);
    d.hex("public key", "1312 bytes", key.public_key());
    d.text(
        "algorithm name",
        "its draft name",
        "cardinal draft algorithm: ML-DSA-44",
    );
    d.hex(
        "algorithm id",
        "BLAKE3 of the draft name",
        &Algorithm::MlDsa44.id(),
    );
    d.hex(
        "fingerprint",
        "BLAKE3(algorithm id || public key)",
        &key.fingerprint(),
    );
    let msg = fixed32("ml-dsa-44 message");
    d.input("message", "M", "ml-dsa-44 message", &msg);
    d.hex("context", "`cardinal 2 object`", OBJECT_CONTEXT);
    d.hex(
        "M'",
        "0 || len(ctx) || ctx || M",
        &prefixed(OBJECT_CONTEXT, &msg),
    );
    let rnd = fixed32("ml-dsa-44 rnd");
    d.input("rnd", "the signing randomness", "ml-dsa-44 rnd", &rnd);
    let sig = key.sign_fixed(OBJECT_CONTEXT, &msg, &rnd).unwrap();
    d.hex("signature", "2420 bytes", &sig);
    // a root
    d.heading("Root 1", "");
    let entropy = fixed32("root phrase");
    let phrase = RecoveryPhrase::from_entropy(&entropy);
    let root = phrase.root_signing_key();
    d.input("entropy", "the phrase's entropy", "root phrase", &entropy);
    d.text("phrase", "its 24 words", &phrase.to_words());
    d.hex(
        "material",
        "derive(\"root key\", entropy), 80 bytes",
        &phrase.root_material()[..],
    );
    d.hex(
        "public key",
        "SLH-DSA-SHAKE-128s (32) then Ed25519 (32)",
        root.public_key(),
    );
    d.text(
        "algorithm name",
        "its draft name",
        "cardinal draft algorithm: root 1",
    );
    d.hex(
        "algorithm id",
        "BLAKE3 of the draft name",
        &Algorithm::Root1.id(),
    );
    d.hex(
        "fingerprint",
        "BLAKE3(algorithm id || public key)",
        &root.fingerprint(),
    );
    let rmsg = fixed32("root message");
    d.input("message", "M", "root message", &rmsg);
    d.hex("context", "`cardinal 2 restore`", RESTORE_CONTEXT);
    let opt: [u8; 16] = fixed("root opt_rand", 16).try_into().unwrap();
    d.input("opt_rand", "16 bytes", "root opt_rand", &opt);
    let rsig = root.sign_fixed(RESTORE_CONTEXT, &rmsg, &opt).unwrap();
    d.hex(
        "signature",
        "SLH-DSA-SHAKE-128s (7856) then Ed25519 (64), 7920 bytes",
        &rsig,
    );
    // weak keys
    d.heading(
        "Weak keys",
        "Each is refused: an ML-DSA-44 key whose t1 has every coefficient 0 \
         or 1023, and a root whose Ed25519 half is of small order.",
    );
    let mut zero = key.public_key().to_vec();
    zero[32..].fill(0);
    let mut ones = zero.clone();
    ones[32..].fill(0xff);
    let mut mixed = zero.clone();
    // the first coefficient 1023, the rest 0
    mixed[32] = 0xff;
    mixed[33] = 0x03;
    d.hex("ML-DSA-44, t1 all 0", "rho of the key above", &zero);
    d.hex("ML-DSA-44, t1 all 1023", "rho of the key above", &ones);
    d.hex(
        "ML-DSA-44, t1 0 and 1023",
        "the first coefficient 1023",
        &mixed,
    );
    let mut small = root.public_key().to_vec();
    small[32..].copy_from_slice(&{
        let mut p = [0u8; 32];
        p[0] = 1;
        p
    });
    d.hex(
        "root, Ed25519 half the identity point",
        "of small order",
        &small,
    );
    // refused signatures
    d.heading(
        "Refused",
        "Signatures that MUST fail, each over the message and under the \
         context of the section its name begins with, by the key there. A \
         root's counts only with both halves good; each half that is good \
         here is the one above.",
    );
    let other = fixed32("another root message");
    d.input("another message", "M'", "another root message", &other);
    let elsewhere = root.sign_fixed(RESTORE_CONTEXT, &other, &opt).unwrap();
    let half = SLH_LEN;
    d.refused(
        "Root 1: SLH-DSA half good, Ed25519 half over another message",
        "the second half is good over \"another message\"",
        &[&rsig[..half], &elsewhere[half..]].concat(),
    );
    d.refused(
        "Root 1: Ed25519 half good, SLH-DSA half over another message",
        "the first half is good over \"another message\"",
        &[&elsewhere[..half], &rsig[half..]].concat(),
    );
    d.refused(
        "Root 1: under another context",
        "good over the message under `cardinal 2 object`",
        &root.sign_fixed(OBJECT_CONTEXT, &rmsg, &opt).unwrap(),
    );
    // ML-DSA-44's signature is c~ (32), z (4 polynomials of 576), and the
    // hint: 80 places for positions, then the count after each polynomial
    let hint = 32 + 4 * 576;
    let total = usize::from(sig[hint + 83]);
    assert!(total < 80, "a place is left over in this signature");
    let mut left_over = sig.clone();
    left_over[hint + 79] = 1;
    d.refused(
        "ML-DSA-44: the hint has a position past its count",
        "the last unused place of the hint is 1, not 0; all else is good",
        &left_over,
    );
    let first = usize::from(sig[hint + 80]);
    assert!(first >= 2, "two positions to swap in the first polynomial");
    let mut swapped = sig.clone();
    swapped.swap(hint, hint + 1);
    d.refused(
        "ML-DSA-44: the hint's positions are out of order",
        "the first two are swapped; they name the same hint",
        &swapped,
    );
    let mut too_many = sig.clone();
    too_many[hint + 83] = 81;
    d.refused(
        "ML-DSA-44: the hint counts more than 80",
        "its last count is 81",
        &too_many,
    );
    let mut z = sig.clone();
    z[32] = 0;
    z[33] = 0;
    z[34] &= 0xfc;
    d.refused(
        "ML-DSA-44: z out of range",
        "z's first coefficient is 2^17, past the bound of 2^17 - 78; the \
         challenge does not match either",
        &z,
    );
    // contexts
    d.heading("Context strings", "");
    for (name, c) in [
        ("object", &b"cardinal 2 object"[..]),
        ("add key", b"cardinal 2 add key"),
        ("restore", b"cardinal 2 restore"),
    ] {
        d.hex(name, &format!("`{}`", String::from_utf8_lossy(c)), c);
    }

    // read back
    let v = d.check();
    let h = "ML-DSA-44";
    let pk = v.bytes(h, "public key");
    assert_eq!(pk, key.public_key());
    assert!(Algorithm::MlDsa44
        .verify(
            &pk,
            &v.bytes(h, "context"),
            &v.bytes(h, "message"),
            &v.bytes(h, "signature")
        )
        .is_ok());
    assert_eq!(Algorithm::MlDsa44.fingerprint(&pk), v.b32(h, "fingerprint"));
    let h = "Root 1";
    let rp = v.bytes(h, "public key");
    assert!(Algorithm::Root1
        .verify(
            &rp,
            &v.bytes(h, "context"),
            &v.bytes(h, "message"),
            &v.bytes(h, "signature")
        )
        .is_ok());
    let h = "Weak keys";
    for n in [
        "ML-DSA-44, t1 all 0",
        "ML-DSA-44, t1 all 1023",
        "ML-DSA-44, t1 0 and 1023",
    ] {
        assert!(Algorithm::MlDsa44.is_weak(&v.bytes(h, n)), "{n}");
    }
    assert!(Algorithm::Root1.is_weak(&v.bytes(h, "root, Ed25519 half the identity point")));
    let refused = v.refused("Refused");
    assert_eq!(refused.len(), 7);
    for (name, signature) in refused {
        let (algorithm, h) = match name.starts_with("Root 1") {
            true => (Algorithm::Root1, "Root 1"),
            false => (Algorithm::MlDsa44, "ML-DSA-44"),
        };
        let (key, ctx, m) = (
            v.bytes(h, "public key"),
            v.bytes(h, "context"),
            v.bytes(h, "message"),
        );
        assert_eq!(signature.len(), algorithm.signature_len(), "{name}");
        assert!(
            algorithm.verify(&key, &ctx, &m, &signature).is_err(),
            "{name}"
        );
    }
}

// ---- space suite 2 --------------------------------------------------------

/// `space-2.json`: a space key of space suite 2, a space entry signed by
/// it, a call key statement and a frame signed by its call key
/// (`suites/space-2.md`, `calls.md#call-keys`).
#[test]
fn space_suite_2() {
    use cardinal_crypto::space2::{self, SpaceKey};
    use cardinald::callkeys;
    let mut d = Doc::new(
        "space-2.json",
        "space suite 2",
        "Space suite 2, a draft ([suites/space-2.md](../suites/space-2.md)): \
         an ML-DSA-44 space key from its seed, named by `BLAKE3` of its \
         1312 bytes; a space entry signed by it in the pure form under \
         `cardinal space 2 entry` over the entry's id, `rnd` fixed; a call \
         key statement signed under `cardinal space 2 call key` over \
         `space id || call id || varint(sequence) || call key`, `rnd` \
         fixed, and the `key` signal that carries it; and a frame signed by \
         the call key over `\"cardinal space 2 call frame\" || call id || \
         voice || number || key || payload` \
         ([calls.md](../spec/calls.md#call-keys)).",
    );
    d.heading("The space key", "");
    let seed = fixed32("space suite 2 key");
    let sk = SpaceKey::from_seed(&seed);
    d.text(
        "suite name",
        "its draft name",
        "cardinal draft space suite: 2",
    );
    d.hex(
        "suite",
        "BLAKE3 of the draft name",
        &cardinal_identity::suites::space_suite_2(),
    );
    d.input("seed", "the seed `ξ`", "space suite 2 key", &seed);
    d.hex("public key", "1312 bytes", sk.public_key());
    d.hex("fingerprint", "BLAKE3(public key)", &sk.fingerprint());

    d.heading("A space entry", "");
    let epoch = EpochKey::from_bytes(fixed32("space suite 2 epoch"));
    let unsigned = SpaceEntryBuilder::new(
        fixed32("space suite 2 space"),
        &[fixed32("space suite 2 parent")],
        fixed32("space suite 2 author"),
        fixed32("space suite 2 author head"),
        epoch.id(),
    )
    .op(cardinal_space::files::create_folder(ROOT, "a folder"))
    .time(1_765_000_000_000)
    .sign(&SigningKey::from_seed(&[1; 32]))
    .unwrap();
    let body = unsigned.signed().inner().clone();
    let mut obj = cardinal_encoding::SignedObject::new(body.clone());
    let rnd = fixed32("space suite 2 entry rnd");
    obj.sign_with(&[sk.fingerprint()], |_, id| {
        sk.sign_fixed(space2::ENTRY_CONTEXT, id, &rnd).unwrap()
    });
    let entry = cardinal_space::SpaceEntry::from_signed(obj.clone()).unwrap();
    assert!(entry.verifies_under(sk.public_key()));
    d.record("body", "the entry", &body);
    d.input(
        "rnd",
        "the signing randomness",
        "space suite 2 entry rnd",
        &rnd,
    );
    d.hex("context", "`cardinal space 2 entry`", space2::ENTRY_CONTEXT);
    d.hex("id", "over the body and the fingerprint", &entry.id());
    d.record("signed object", "as stored", &obj.to_record());
    d.record(
        "signature record",
        "2460 bytes encoded",
        &obj.signatures()[0].to_record(),
    );

    d.heading("A call key statement", "");
    let (space, call) = (fixed32("space suite 2 space"), {
        let c: [u8; 16] = fixed("space suite 2 call", 16).try_into().unwrap();
        c
    });
    let call_key = SigningKey::from_seed(&fixed32("space suite 2 call key"));
    let sequence = 1_765_000_000u64;
    let m = callkeys::signed_bytes(&space, &call, sequence, &call_key.public_key());
    let srnd = fixed32("space suite 2 statement rnd");
    let statement = callkeys::Statement {
        identity: fixed32("space suite 2 author"),
        space_key: sk.fingerprint(),
        sequence,
        call_key: call_key.public_key(),
        signature: sk.sign_fixed(space2::CALL_KEY_CONTEXT, &m, &srnd).unwrap(),
    };
    d.input("call", "the call id, 16 bytes", "space suite 2 call", &call);
    d.input(
        "call key seed",
        "the Ed25519 call key's private key",
        "space suite 2 call key",
        &fixed32("space suite 2 call key"),
    );
    d.hex(
        "message",
        "space id || call id || varint(sequence) || call key",
        &m,
    );
    d.hex(
        "context",
        "`cardinal space 2 call key`",
        space2::CALL_KEY_CONTEXT,
    );
    d.input(
        "rnd",
        "the signing randomness",
        "space suite 2 statement rnd",
        &srnd,
    );
    d.record(
        "statement",
        "the call key statement",
        &statement.to_record(),
    );
    d.hex(
        "key signal",
        "the `key` signal, kind 7",
        &callkeys::key_signal(&space, &call, &statement),
    );

    d.heading("A frame", "");
    let voice: [u8; 8] = sk.fingerprint()[..8].try_into().unwrap();
    let payload = fixed("space suite 2 frame payload", 40);
    let frame = callkeys::frame(
        space2::CALL_FRAME_CONTEXT,
        &call_key,
        sequence as u8,
        &call,
        &voice,
        88_250_000,
        &payload,
    );
    d.input(
        "payload",
        "40 bytes",
        "space suite 2 frame payload",
        &payload,
    );
    d.hex(
        "frame",
        "voice, number 88250000, key, signature, payload",
        &frame,
    );

    // read back
    let v = d.check();
    let pk = v.bytes("The space key", "public key");
    let e = cardinal_space::SpaceEntry::decode(&v.bytes("A space entry", "signed object")).unwrap();
    assert!(e.signed_in_suite_2() && e.verifies_under(&pk));
    let sig = v.bytes("A call key statement", "key signal");
    let (sp, c, st) = callkeys::read_key_signal(&sig).unwrap();
    assert!(st.verifies(&sp, &c, &pk));
    let fb = v.bytes("A frame", "frame");
    let f = callkeys::Frame::parse(&fb).unwrap();
    assert!(f.signed_by(space2::CALL_FRAME_CONTEXT, &c, &st.call_key));
    assert_eq!(f.key, st.sequence as u8);
}

// ---- every stored format (D303) -------------------------------------------

// The identity ops, the ops of a succession, and the nodes of the account,
// the journal, the relationship and the group that no file above pins:
// one file each, in modules beside this one, made as the files above are.
#[path = "base_vectors/identity_ops.rs"]
mod identity_ops;
#[path = "base_vectors/judged.rs"]
mod judged;
#[path = "base_vectors/nodes.rs"]
mod nodes;
#[path = "base_vectors/succession.rs"]
mod succession;

/// Someone besides Ana, made as the reference service makes a person, with
/// every input drawn from `label`: a root from 32 bytes of entropy, as a
/// phrase's; a genesis as Ana's, its device at admin power, a policy naming
/// no guardians, and its encryption key wrapped to the device and to the
/// recovery key; and the device's space key of space suite 1 listed alone
/// in the entry after it (D136, D187).
struct Person {
    device: DeviceKeys,
    enc: HybridKeyPair,
    log: IdentityLog,
}

impl Person {
    fn id(&self) -> [u8; 32] {
        self.log.id()
    }
}

fn person(label: &str) -> Person {
    let phrase = RecoveryPhrase::from_entropy(&fixed32(&format!("{label} entropy")));
    let root = phrase.root_signing_key();
    let recovery = phrase.recovery_key_pair();
    let device = device(&format!("{label} device"));
    let enc = HybridKeyPair::from_seed(&fixed32(&format!("{label} encryption key")));
    let binding = root.fingerprint();
    let link = device.link.public_key();
    let proof = add_key_proof(
        &Fixed(&device.signing, &format!("{label} device proof")),
        &binding,
        Power::Admin,
        Some(link),
    )
    .unwrap();
    let secret = enc.secret_bytes();
    let wrap = seal_as(
        &format!("{label} wrap"),
        link,
        &secret[..],
        WRAP_CONTEXT,
        &binding,
    );
    let rwrap = seal_as(
        &format!("{label} recovery wrap"),
        recovery.public_key(),
        &secret[..],
        RECOVERY_WRAP_CONTEXT,
        &binding,
    );
    let genesis = EntryBuilder::genesis(Protocol::draft())
        .op(IdentityOp::add_key(
            root.public_key(),
            Algorithm::Root1,
            Power::Root,
            None,
            None,
            Some(recovery.public_key()),
        ))
        .op(IdentityOp::add_key(
            device.signing.public_key(),
            Algorithm::MlDsa44,
            Power::Admin,
            Some(link),
            Some(proof),
            None,
        ))
        .op(IdentityOp::set_recovery_unguarded(None, None))
        .op(IdentityOp::set_encryption_key(
            enc.public_key(),
            &[Wrap {
                target: device.key(),
                fingerprint: enc.public_key().fingerprint(),
                sealed: wrap.sealed.clone(),
            }],
            std::slice::from_ref(&rwrap.sealed),
            &[],
        ))
        .sign(&Fixed(&root, &format!("{label} genesis signature")))
        .unwrap();
    let id = genesis.id();
    let listed = EntryBuilder::new(id, &[id])
        .op(device.space_key_op())
        .sign(&Fixed(
            &device.signing,
            &format!("{label} space key listing signature"),
        ))
        .unwrap();
    let mut log = IdentityLog::from_genesis(genesis).unwrap();
    log.insert_bytes(&listed.encode()).unwrap();
    assert!(log.state().is_valid(&listed.id()));
    Person { device, enc, log }
}

/// A space made by `log`'s `device` as the reference service makes one
/// (`Space::create_with`), but for what it draws at random: its first
/// epoch's key is `fixed(label || " epoch key")`, and the wrap of it to
/// each encryption key of `to`, `(who, key)`, is sealed as
/// `label || " wrap " || who`. Time 1765000000000 ms. Opened from its
/// sealed genesis by `open_with`, with `log` the genesis author's.
struct Made {
    space: Space,
    sealed: SealedEntry,
    epoch: EpochKey,
    wraps: Vec<Sealing>,
}

fn made_space(
    log: &IdentityLog,
    device: &DeviceKeys,
    label: &str,
    profile: Profile,
    ops: Vec<SpaceOp>,
    to: &[(&str, &HybridPublicKey)],
    open_with: &HybridKeyPair,
) -> Made {
    let epoch = EpochKey::from_bytes(fixed32(&format!("{label} epoch key")));
    let wraps: Vec<Sealing> = to
        .iter()
        .map(|(who, k)| {
            seal_as(
                &format!("{label} wrap {who}"),
                k,
                epoch.bytes(),
                SPACE_KEY_CONTEXT,
                &epoch.id(),
            )
        })
        .collect();
    let sealed_wraps: Vec<Sealed> = wraps.iter().map(|w| w.sealed.clone()).collect();
    let head = cardinal_space::space::author_head(log, &device.space_key());
    let written = cardinal_space::state::as_written(profile, ops.clone(), |_| None);
    let g = SpaceEntryBuilder::genesis(log.id(), head, epoch.id())
        .op(SpaceOp::start(profile))
        .ops(written)
        .wraps(&sealed_wraps)
        .member_keys(to.iter().map(|(_, k)| cardinal_space::entry::key_mark(k)))
        .time(SPACE_TIME)
        .sign(&device.space)
        .unwrap();
    let sealed = SealedEntry::seal(&g, &epoch, Some(sealed_wraps)).unwrap();
    // the service writes the same genesis but for its random epoch key
    let keys: Vec<&HybridPublicKey> = to.iter().map(|(_, k)| *k).collect();
    let (theirs, _) =
        Space::create_with(profile, log, &device.space, &keys, ops, Some(SPACE_TIME)).unwrap();
    let records = |e: &cardinal_space::SpaceEntry| -> Vec<Record> {
        e.ops().iter().map(|o| o.record().clone()).collect()
    };
    assert_eq!(records(theirs.entry(&theirs.id()).unwrap()), records(&g));
    let space = Space::open_genesis(
        &SealedEntry::decode(&sealed.encode()).unwrap(),
        &[open_with],
        Some(log.state()),
    )
    .unwrap();
    assert_eq!(space.id(), g.id());
    Made {
        space,
        sealed,
        epoch,
        wraps,
    }
}

/// The ops of a written entry, as its record holds them.
fn ops_of(space: &Space, e: &[u8; 32]) -> Vec<Record> {
    let e = space.entry(e).unwrap();
    e.ops().iter().map(|o| o.record().clone()).collect()
}

/// The grant of grant.json, signed.
fn the_grant(a: &Ana) -> (Grant, Vec<u8>, DeviceKey) {
    let host_device = DeviceKey::from_seed(&fixed32("grant host device"));
    let grant = Grant {
        host: fixed32("grant host identity"),
        served: a.log.id(),
        services: vec![MAILBOX, RENDEZVOUS, RELAY],
        quota: Some(Quota {
            outstanding: Some(1000),
            per_day: Some(5000),
            relay_bytes: Some(50_000_000),
        }),
        storage_bytes: None,
        retention_days: Some(30),
        endpoints: vec![Endpoint::parse("192.0.2.7:7171").unwrap()],
        link_key: HybridKeyPair::from_seed(&fixed32("grant host link"))
            .public_key()
            .clone(),
    };
    let bytes = grant.sign(&Fixed(&host_device, "grant signature")).unwrap();
    (grant, bytes, host_device)
}
