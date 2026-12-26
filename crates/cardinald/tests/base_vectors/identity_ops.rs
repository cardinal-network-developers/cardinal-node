//! `identity-ops.json` (D303): the identity ops no other file pins alone in
//! an entry, on Ana's log after identity.json's entries: a `wrap`, a
//! `remove_key`, a `set_protocol`, and a root replacement.

use super::*;

const TABLET_PROOF_RND: &str = "identity ops tablet proof";
const TABLET_ADDED_RND: &str = "identity ops tablet added signature";
const WRAP_RND: &str = "identity ops wrap signature";
const REMOVED_RND: &str = "identity ops remove signature";
const PROTOCOL_RND: &str = "identity ops protocol signature";
const NEW_ROOT_PROOF_RAND: &str = "identity ops new root proof";
const REPLACED_RAND: &str = "identity ops root replacement signature";

/// The ops of an entry, as records, less the fields `without` names in an
/// op whose number is the first of the pair: what is drawn at random.
fn op_records(e: &IdentityEntry, without: &[(u64, &[u64])]) -> Vec<Record> {
    e.ops()
        .iter()
        .map(|o| {
            let r = o.record().clone();
            let n = r.get(0).and_then(Value::as_uint);
            match without.iter().find(|(op, _)| Some(*op) == n) {
                Some((_, keys)) => r.without(keys),
                None => r,
            }
        })
        .collect()
}

#[test]
fn identity_ops() {
    let a = ana();
    let id = a.log.id();
    let mut log = a.log.clone_for_vectors();
    let tablet = device("identity ops tablet");
    let tablet_link = tablet.link.public_key();

    // A tablet, added at device power by the admin device, with no wrap:
    // as `IdentityLog::add_key` writes it given no encryption key.
    let proof = add_key_proof(
        &Fixed(&tablet.signing, TABLET_PROOF_RND),
        &id,
        Power::Device,
        Some(tablet_link),
    )
    .unwrap();
    let tablet_added = EntryBuilder::new(id, &[a.listed.id()])
        .op(IdentityOp::add_key(
            tablet.signing.public_key(),
            Algorithm::MlDsa44,
            Power::Device,
            Some(tablet_link),
            Some(proof),
            None,
        ))
        .sign(&Fixed(&a.admin.signing, TABLET_ADDED_RND))
        .unwrap();
    log.insert_bytes(&tablet_added.encode()).unwrap();
    assert!(log.open_encryption_key(&tablet).is_err());

    // A `wrap` alone: encryption key 2 for the tablet.
    let secret2 = a.enc2.secret_bytes();
    let tw = seal_as(
        "identity ops tablet wrap",
        tablet_link,
        &secret2[..],
        WRAP_CONTEXT,
        &id,
    );
    let wrapped = EntryBuilder::new(id, &[tablet_added.id()])
        .op(IdentityOp::wrap(&[Wrap {
            target: tablet.key(),
            fingerprint: a.enc2.public_key().fingerprint(),
            sealed: tw.sealed.clone(),
        }]))
        .sign(&Fixed(&a.admin.signing, WRAP_RND))
        .unwrap();
    log.insert_bytes(&wrapped.encode()).unwrap();
    assert_eq!(
        log.open_encryption_key(&tablet).unwrap().public_key(),
        a.enc2.public_key()
    );

    // `remove_key` of the tablet, as `IdentityLog::remove_key` writes it.
    let mut twin = log.clone_for_vectors();
    let theirs = twin.remove_key(&a.admin.signing, &tablet.key()).unwrap();
    let removed = EntryBuilder::new(id, &[wrapped.id()])
        .op(IdentityOp::remove_key(tablet.key()))
        .sign(&Fixed(&a.admin.signing, REMOVED_RND))
        .unwrap();
    assert_eq!(op_records(&theirs, &[]), op_records(&removed, &[]));
    log.insert_bytes(&removed.encode()).unwrap();

    // `set_protocol` naming the zero base, the one this software speaks.
    let protocol = EntryBuilder::new(id, &[removed.id()])
        .op(IdentityOp::set_protocol(&Protocol::draft()))
        .sign(&Fixed(&a.admin.signing, PROTOCOL_RND))
        .unwrap();
    log.insert_bytes(&protocol.encode()).unwrap();

    // A root replacement: the root replaces itself with one from a new
    // phrase, as `IdentityLog::replace_root` writes it.
    let new_phrase = RecoveryPhrase::from_entropy(&fixed32("identity ops new phrase"));
    let new_root = new_phrase.root_signing_key();
    let new_recovery = new_phrase.recovery_key_pair();
    let root_message = add_key_proof_message(&id, &new_root.fingerprint(), 3, None);
    let root_proof = add_key_proof(
        &Fixed(&new_root, NEW_ROOT_PROOF_RAND),
        &id,
        Power::Root,
        None,
    )
    .unwrap();
    let mut twin = log.clone_for_vectors();
    let theirs = twin.replace_root(&a.root, &new_phrase, None).unwrap();
    let replaced = EntryBuilder::new(id, &[protocol.id()])
        .op(IdentityOp::add_key(
            new_root.public_key(),
            Algorithm::Root1,
            Power::Root,
            None,
            Some(root_proof.clone()),
            Some(new_recovery.public_key()),
        ))
        .op(IdentityOp::remove_key(a.root.fingerprint()))
        .sign(&Fixed(&a.root, REPLACED_RAND))
        .unwrap();
    assert_eq!(
        op_records(&theirs, &[(1, &[5])]),
        op_records(&replaced, &[(1, &[5])])
    );
    log.insert_bytes(&replaced.encode()).unwrap();

    let st = log.state();
    for e in [&tablet_added, &wrapped, &removed, &protocol, &replaced] {
        assert!(st.is_valid(&e.id()), "entry {}", hex::encode(e.id()));
    }
    assert_eq!(st.power(&tablet.key()), None);
    assert_eq!(st.unknown_base, None);
    assert!(!st.base_undecided);
    assert_eq!(st.power(&new_root.fingerprint()), Some(Power::Root));
    assert_eq!(st.power(&a.root.fingerprint()), None);

    let mut d = Doc::new(
        "identity-ops.json",
        "identity ops",
        "Four identity ops no other file pins alone in an entry \
         ([identity.md](../spec/identity.md#operations)), on Ana's log of \
         [identity.json](identity.json), after its entry listing the admin \
         device's space key: a tablet added at device power with no wrap; a \
         `wrap` of encryption key 2 for it; a `remove_key` of it; a \
         `set_protocol` naming the zero base; and a root replacement \
         ([identity.md](../spec/identity.md#roots)). Each entry's one parent \
         is the entry before it.",
    );
    d.heading("Inputs", "");
    d.hex(
        "tablet key",
        "ML-DSA-44 public key from the seed `ξ = fixed(\"identity ops tablet\")`",
        tablet.signing.public_key(),
    );
    d.hex("tablet fingerprint", "its fingerprint", &tablet.key());
    d.value(
        "tablet link key",
        "the hybrid key pair from the seed `fixed(\"identity ops tablet link\")`",
        &hybrid(tablet_link),
    );
    d.input(
        "new phrase entropy",
        "the 32 bytes of the new phrase",
        "identity ops new phrase",
        &new_phrase.entropy()[..],
    );
    d.text("new phrase", "its 24 words", &new_phrase.to_words());
    d.hex(
        "new root key",
        "the SLH-DSA-SHAKE-128s public key, then the Ed25519 public key, from \
         the new phrase",
        new_root.public_key(),
    );
    d.hex(
        "new root fingerprint",
        "`BLAKE3(BLAKE3(\"cardinal draft algorithm: root 1\") || new root key)`",
        &new_root.fingerprint(),
    );
    d.value(
        "new recovery public key",
        "the hybrid key pair from the new phrase's recovery seed",
        &hybrid(new_recovery.public_key()),
    );

    d.heading(
        "A tablet",
        "Signed by the admin device, `rnd = fixed(\"identity ops tablet added \
         signature\")`: `add_key` of the tablet at device power (1), with \
         field 7, its link key and proof (`rnd = fixed(\"identity ops tablet \
         proof\")`), bound to the identity id, and no `wrap`: the tablet \
         cannot open the encryption key yet. Its one parent is the admin \
         device's space key listing of identity.json.",
    );
    d.record(
        "signed object",
        "the entry",
        &tablet_added.signed().to_record(),
    );
    d.hex("entry id", "its id", &tablet_added.id());

    d.heading(
        "A wrap",
        "Signed by the admin device, `rnd = fixed(\"identity ops wrap \
         signature\")`: `wrap` (op 4) alone, of encryption key 2 for the \
         tablet, `{1: tablet fingerprint, 2: fingerprint of encryption key 2, \
         3: sealed}`, the sealed record sealing key 2's private material to \
         the tablet's link key under `\"cardinal 2 identity key\" || identity \
         id`.",
    );
    d.sealing(&tw);
    d.record("op", "the `wrap`", wrapped.ops()[0].record());
    d.record("signed object", "the entry", &wrapped.signed().to_record());
    d.hex("entry id", "its id", &wrapped.id());

    d.heading(
        "Removing a key",
        "Signed by the admin device, `rnd = fixed(\"identity ops remove \
         signature\")`: `remove_key` (op 2) of the tablet, by its fingerprint.",
    );
    d.record("op", "the `remove_key`", removed.ops()[0].record());
    d.record("signed object", "the entry", &removed.signed().to_record());
    d.hex("entry id", "its id", &removed.id());

    d.heading(
        "A protocol record",
        "Signed by the admin device, `rnd = fixed(\"identity ops protocol \
         signature\")`: `set_protocol` (op 10) of the protocol record naming \
         the zero base, 32 zero bytes, and no field 3, since an identity has \
         no space suite ([evolution.md](../spec/evolution.md#declaring-what-you-speak)). \
         The log's base stays the zero base.",
    );
    d.record("op", "the `set_protocol`", protocol.ops()[0].record());
    d.record("signed object", "the entry", &protocol.signed().to_record());
    d.hex("entry id", "its id", &protocol.id());

    d.heading(
        "A root replacement",
        "Signed by the root, under `cardinal 2 object` over its id, the \
         SLH-DSA half's `opt_rand` `fixed(\"identity ops root replacement \
         signature\")` (16 bytes): exactly `add_key` of the new root at root \
         power (3), whole, with its proof and the new phrase's recovery \
         public key, no link key and no field 7, then `remove_key` of the \
         old root by its fingerprint. The proof is the new root's signature \
         under `cardinal 2 add key`, `opt_rand` `fixed(\"identity ops new \
         root proof\")` (16 bytes), over the identity id, the new root's \
         fingerprint and `varint(3)`: a root has no link key. It is 7920 \
         bytes.",
    );
    d.hex(
        "proof message",
        "`identity id || new root fingerprint || varint(3)`",
        &root_message,
    );
    d.hex("proof", "the new root's signature over it", &root_proof);
    d.record("signed object", "the entry", &replaced.signed().to_record());
    d.hex("entry id", "its id", &replaced.id());

    // read back: the entries, in order, on Ana's log, by its own readers
    let v = d.check();
    let mut back = a.log.clone_for_vectors();
    let heads = [
        "A tablet",
        "A wrap",
        "Removing a key",
        "A protocol record",
        "A root replacement",
    ];
    for h in heads {
        let e = IdentityEntry::decode(&v.bytes(h, "signed object")).unwrap();
        assert_eq!(e.id(), v.b32(h, "entry id"), "{h}");
        back.insert_bytes(&e.encode()).unwrap();
        assert!(back.state().is_valid(&e.id()), "{h}");
        if h == "A wrap" {
            assert_eq!(
                back.open_encryption_key(&tablet).unwrap().public_key(),
                a.enc2.public_key()
            );
        }
    }
    for h in ["A wrap", "Removing a key", "A protocol record"] {
        let e = IdentityEntry::decode(&v.bytes(h, "signed object")).unwrap();
        assert_eq!(e.ops().len(), 1);
        assert_eq!(e.ops()[0].record().encode(), v.bytes(h, "op"), "{h}");
    }
    let st = back.state();
    let tablet_key = v.b32("Inputs", "tablet fingerprint");
    assert_eq!(st.power(&tablet_key), None);
    assert!(st.removed().any(|k| *k == tablet_key));
    assert_eq!(st.unknown_base, None);
    let new_key = v.b32("Inputs", "new root fingerprint");
    assert_eq!(st.power(&new_key), Some(Power::Root));
    assert_eq!(st.roots.keys().copied().collect::<Vec<_>>(), vec![new_key]);
    let phrase = RecoveryPhrase::parse(v.string("Inputs", "new phrase")).unwrap();
    assert_eq!(
        &phrase.entropy()[..],
        &v.bytes("Inputs", "new phrase entropy")[..]
    );
    assert_eq!(
        &phrase.root_signing_key().public_key()[..],
        &v.bytes("Inputs", "new root key")[..]
    );
    let h = "A root replacement";
    assert!(cardinal_identity::entry::check_add_key_proof(
        &id,
        Algorithm::Root1,
        &v.bytes("Inputs", "new root key"),
        3,
        None,
        &v.bytes(h, "proof"),
    ));
    assert_eq!(
        add_key_proof_message(&id, &new_key, 3, None),
        v.bytes(h, "proof message")
    );
    assert_eq!(v.bytes(h, "proof").len(), 7920);
}
