//! `judged.json` (D359): entries that are refused, entries that are kept
//! and count for nothing, and entries that count, each a case the
//! specification decides in a sentence and no other file held. All are of
//! Ana's log of identity.json and of the space of space.json.

use super::*;
use cardinal_encoding::SignedObject;
use cardinal_identity::suites::space_suite_1;
use cardinal_identity::Error;

const RND: &str = "judged signature";

/// Any record signed as an identity entry is, whatever it holds.
fn signed_by(r: Record, k: &dyn IdentitySigner) -> Vec<u8> {
    let mut obj = SignedObject::new(r);
    cardinal_crypto::sign_identity_object(&mut obj, k).unwrap();
    obj.encode()
}

fn op(n: u32) -> Record {
    Record::new().with(0, n)
}

/// A space key that is no encoding of a point: no x has the y 2.
fn no_point() -> [u8; 32] {
    let mut b = [0; 32];
    b[0] = 2;
    b
}

fn judged(d: &mut Doc, name: &str, what: &str, b: &[u8], valid: bool) {
    d.push(json!({"name": name, "what": what, "hex": hex::encode(b), "valid": valid}));
}

fn refused_entries(d: &mut Doc, a: &Ana) {
    let by = Fixed(&a.admin.signing, RND);
    let later = EntryBuilder::new(a.log.id(), &[a.listed.id()]);
    let r = later.record();
    let mut without = r.clone();
    without.remove(3);
    d.heading(
        "Entries of an identity",
        "Each follows identity.json's entry listing the admin device's space key, and is signed \
         by the admin device, `rnd = fixed(\"judged signature\")`. What is not valid is \
         malformed: refused, and never held.",
    );
    let known = Value::from(Protocol::draft().to_record());
    for (name, what, r, valid) in [
        ("no ops", "field 3 the empty list", r.clone(), true),
        (
            "a field nobody defined",
            "a field 99, which changes nothing and is kept",
            r.clone().with(99, "?"),
            true,
        ),
        ("no list of ops", "field 3 left out", without, false),
        (
            "an op that is no record",
            "the integer 1 in the op list",
            r.clone().with(3, Value::list([1u32])),
            false,
        ),
        (
            "a protocol record in a later entry",
            "field 5, the genesis's own",
            r.clone().with(5, known),
            false,
        ),
        (
            "a number where a genesis has its protocol record",
            "field 5 the integer 1",
            r.clone().with(5, 1u32),
            false,
        ),
    ] {
        judged(d, name, what, &signed_by(r, &by), valid);
    }

    d.heading(
        "Geneses of an identity",
        "Each signed by Ana's root, its SLH-DSA half's `opt_rand` `fixed(\"judged \
         signature\")` (16 bytes), and with the least that is enough, her root with its \
         recovery public key and a policy naming no guardians, but for what its name says.",
    );
    let root = IdentityOp::add_key(
        a.root.public_key(),
        Algorithm::Root1,
        Power::Root,
        None,
        None,
        Some(a.recovery.public_key()),
    );
    let other = RecoveryPhrase::from_entropy(&fixed32("judged other phrase"));
    let second = IdentityOp::add_key(
        other.root_signing_key().public_key(),
        Algorithm::Root1,
        Power::Root,
        None,
        None,
        Some(other.recovery_key_pair().public_key()),
    );
    let policy = IdentityOp::set_recovery_unguarded(None, None);
    let changes = IdentityOp::set_recovery_unguarded(Some(a.log.id()), None);
    let controlled = IdentityOp::set_recovery_unguarded(None, Some(a.root.fingerprint()));
    let nothing = [op(99), op(2)].map(IdentityOp::from_record);
    let by = Fixed(&a.root, RND);
    let mut one = |name: &str, what: &str, ops: &[&IdentityOp], valid| {
        let b = EntryBuilder::genesis(Protocol::draft());
        let b = ops.iter().fold(b, |b, op| b.op((*op).clone()));
        judged(d, name, what, &signed_by(b.record(), &by), valid);
    };
    one("the least", "an identity", &[&root, &policy], true);
    one(
        "ops nobody may write",
        "an op 99, and a `remove_key` that names no key: they do nothing, and the genesis \
         stands without them",
        &[&root, &policy, &nothing[0], &nothing[1]],
        true,
    );
    one("no policy", "no `set_recovery`", &[&root], false);
    one(
        "two policies",
        "two `set_recovery`",
        &[&root, &policy, &policy],
        false,
    );
    one(
        "a policy that changes another",
        "`set_recovery` field 7",
        &[&root, &changes],
        false,
    );
    one(
        "a policy with a controller",
        "`set_recovery` field 8",
        &[&root, &controlled],
        false,
    );
    one(
        "two roots",
        "the other from the phrase of `fixed(\"judged other phrase\")`",
        &[&root, &second, &policy],
        false,
    );
}

/// Entries after which a log is held unjudged, or is not.
fn held_logs(d: &mut Doc, a: &Ana) {
    d.heading(
        "Bases and algorithms nobody knows",
        "Each value is the entries to add to Ana's log after her admin device's space key \
         listing, one after another in the array. `held` says whether the whole log is then \
         held unjudged (evolution.md#a-base-a-device-does-not-know, \
         identity.md#operations). The base is `fixed(\"judged base\")` and the algorithm \
         `fixed(\"judged algorithm\")`; the phone is of device power.",
    );
    let (id, last) = (a.log.id(), a.listed.id());
    let base = Protocol {
        base: fixed32("judged base"),
    };
    let named = IdentityOp::set_protocol(&base);
    let link = a.phone.link.public_key();
    let strange = IdentityOp::from_record(
        op(1)
            .with(1, fixed("judged key", 100))
            .with(2, 1u32)
            .with(3, link.to_record())
            .with(5, fixed("judged proof", 100))
            .with(7, fixed32("judged algorithm")),
    );
    let admin = Fixed(&a.admin.signing, RND);
    let phone = Fixed(&a.phone.signing, RND);
    let root = Fixed(&a.root, RND);
    let entry = |on: [u8; 32], op: &IdentityOp, by: &dyn IdentitySigner| {
        EntryBuilder::new(id, &[on])
            .op(op.clone())
            .sign(by)
            .unwrap()
    };
    let removed = entry(last, &IdentityOp::remove_key(a.admin.key()), &root);
    for (name, what, entries, held) in [
        (
            "a base named by a key that may",
            "`set_protocol` by the admin device",
            vec![entry(last, &named, &admin)],
            true,
        ),
        (
            "a base named by a key that may not",
            "`set_protocol` by the phone: the entry is not valid, and says nothing",
            vec![entry(last, &named, &phone)],
            false,
        ),
        (
            "a base named by a key removed beside it",
            "the root removes the admin device, and the admin device's `set_protocol` is \
             beside that: not valid",
            vec![removed.clone(), entry(last, &named, &admin)],
            false,
        ),
        (
            "an algorithm named by a key that may",
            "`add_key` of a key of it by the admin device",
            vec![entry(last, &strange, &admin)],
            true,
        ),
        (
            "an algorithm named by a key that may not",
            "`add_key` of a key of it by the phone",
            vec![entry(last, &strange, &phone)],
            false,
        ),
        (
            "an algorithm named by a key removed beside it",
            "the root removes the admin device, and its `add_key` is beside that",
            vec![removed, entry(last, &strange, &admin)],
            false,
        ),
    ] {
        d.push(json!({
            "name": name,
            "what": what,
            "hex": hex::encode(entries.last().unwrap().encode()),
            "entries": entries.iter().map(|e| hex::encode(e.encode())).collect::<Vec<_>>(),
            "held": held,
        }));
    }
}

/// Nobody guards themselves.
fn own_guardian(d: &mut Doc, a: &Ana) {
    let id = a.log.id();
    let salt = fixed32("judged salt");
    let record = seal_as(
        "judged guardian record",
        a.admin.link.public_key(),
        b"no record",
        b"guardian",
        &id,
    );
    let policy = IdentityOp::set_recovery(
        &[guardian_commitment(&salt, &id)],
        1,
        0,
        std::slice::from_ref(&record.sealed),
        None,
        &[],
        Some(id),
        None,
    );
    let policy = EntryBuilder::new(id, &[a.listed.id()])
        .op(policy)
        .sign(&Fixed(&a.root, RND))
        .unwrap();
    let taker = RecoveryPhrase::from_entropy(&fixed32("judged taker"));
    let new = HybridKeyPair::from_seed(&fixed32("judged taker link"));
    let new_root = taker.root_signing_key();
    let recover = IdentityOp::recover(
        new_root.public_key(),
        &[],
        new.public_key(),
        policy.id(),
        taker.recovery_key_pair().public_key(),
    );
    let recover = EntryBuilder::new(id, &[policy.id()])
        .op(recover)
        .sign(&Fixed(&new_root, RND))
        .unwrap();
    let confirm = EntryBuilder::new(id, &[policy.id()])
        .op(IdentityOp::confirm(recover.id(), 1, salt, None))
        .sign(&Fixed(&a.root, RND))
        .unwrap();
    d.heading(
        "Nobody guards themselves",
        "Ana's root names Ana herself as her one guardian, threshold 1, no delay; someone with \
         a new root writes a `recover` under that policy; and Ana's own root confirms it in \
         her own log. The confirmation counts for nothing (identity.md#how-guardians-act): \
         the `recover` is not in effect, and Ana's root still is. The three follow her admin \
         device's space key listing.",
    );
    for (name, what, e) in [
        ("the policy", "`set_recovery`, in effect", &policy),
        ("the recovery", "`recover`, not in effect", &recover),
        ("the confirmation", "`confirm`, by Ana's root", &confirm),
    ] {
        d.record(name, what, &e.signed().to_record());
    }
    d.hex(
        "the root in effect",
        "its fingerprint",
        &a.root.fingerprint(),
    );
}

/// What an `add_space_key` lists.
fn space_keys(d: &mut Doc, a: &Ana) {
    d.heading(
        "Space keys",
        "`entries` add `add_space_key` ops for the phone in space suite 1, one after another, \
         after the admin device's listing, each signed by the admin device. `space_key` is the \
         phone's space key at the last, or empty where it has none (identity.md#space-keys, \
         suites/space-1.md#add_space_key).",
    );
    let good = fixed_space_key("judged space key");
    let other = fixed_space_key("judged other space key");
    let mut small = [0u8; 32];
    small[0] = 1;
    let none: &[u8] = &[];
    for (name, what, keys, is) in [
        ("one", "a space key", vec![&good[..]], &good[..]),
        ("one twice", "the same bytes", vec![&good, &good], &good),
        (
            "two",
            "they are not the same: none",
            vec![&good, &other],
            none,
        ),
        (
            "of another length",
            "31 bytes list no key: the first stands",
            vec![&good, &good[..31]],
            &good,
        ),
        (
            "of small order",
            "the identity point lists no key: the first stands",
            vec![&good, &small],
            &good,
        ),
        (
            "no point",
            "32 bytes that are no encoding of a point are listed like any key: with another, \
             none",
            vec![&good, &no_point()],
            none,
        ),
    ] {
        let mut last = a.listed.id();
        let mut entries = Vec::new();
        for (n, k) in keys.iter().enumerate() {
            let e = EntryBuilder::new(a.log.id(), &[last])
                .op(IdentityOp::add_space_key(a.phone.key(), space_suite_1(), k))
                .sign(&Fixed(&a.admin.signing, &format!("{RND} {n}")))
                .unwrap();
            last = e.id();
            entries.push(hex::encode(e.encode()));
        }
        d.push(json!({
            "name": name,
            "what": what,
            "hex": entries.last().unwrap(),
            "entries": entries,
            "space_key": hex::encode(is),
        }));
    }
}

fn fixed_space_key(label: &str) -> [u8; 32] {
    SigningKey::from_seed(&fixed32(label)).public_key()
}

fn space_entries(d: &mut Doc, a: &Ana) {
    let (space, _, _, epoch) = files_space(a);
    let head = space.entry(&space.id()).unwrap().author_head();
    let base = |ops: Value| {
        Record::new()
            .with(0, cardinal_encoding::kind::SPACE_ENTRY)
            .with(1, space.id())
            .with(2, Value::list([space.id()]))
            .with(3, a.log.id())
            .with(4, head)
            .with(5, ops)
            .with(6, SPACE_TIME + 1000)
            .with(7, epoch.id())
    };
    let ops = |r: Record| base(Value::list([r]));
    let sealed = |r: Record| {
        let mut obj = SignedObject::new(r);
        a.admin.space.sign_object(&mut obj);
        SealedEntry::seal_bytes(obj.encode(), &epoch, None)
            .unwrap()
            .encode()
    };
    let none = || base(Value::list(Vec::<Value>::new()));
    let mut without = none();
    without.remove(5);
    d.heading(
        "Entries of a space, malformed",
        "Sealed entries of space.json's space, after its genesis, signed by the admin device's \
         space key and sealed under the space's epoch. What is not valid is malformed: \
         refused, and never held.",
    );
    judged(d, "no ops", "field 5 the empty list", &sealed(none()), true);
    let odd = none().with(99, "?");
    let what = "a field 99, which changes nothing and is kept";
    judged(d, "a field nobody defined", what, &sealed(odd), true);
    let mut untimed = none();
    untimed.remove(6);
    judged(d, "no time", "field 6 left out", &sealed(untimed), true);
    judged(
        d,
        "no list of ops",
        "field 5 left out",
        &sealed(without),
        false,
    );
    let number = base(Value::list([1u32]));
    let what = "the integer 1 in the op list";
    judged(d, "an op that is no record", what, &sealed(number), false);

    d.heading(
        "Entries of a space, invalid",
        "As above, each with one `keep` of the phone's space key, `fixed(\"judged space \
         key\")`'s, that keeps the genesis. What is not valid has an op nobody defined, which \
         is allowed to no role: the entry is held, and counts for nothing.",
    );
    let phone = fixed_space_key("judged space key");
    let keep = || op(7).with(1, phone).with(2, Value::list([space.id()]));
    let left = || Value::list([[1u8; 32]]);
    for (name, what, r, valid) in [
        ("a keep", "fields 1 and 2", keep(), true),
        ("alone", "field 4 as 1", keep().with(4, 1u32), true),
        ("alone as 0", "field 4 as 0", keep().with(4, 0u32), false),
        ("reviewed", "field 3 as 1", keep().with(3, 1u32), true),
        ("reviewed as 0", "field 3 as 0", keep().with(3, 0u32), false),
        (
            "left out, reviewed",
            "field 5 beside field 3",
            keep().with(3, 1u32).with(5, left()),
            true,
        ),
        (
            "left out, not reviewed",
            "field 5 without field 3",
            keep().with(5, left()),
            false,
        ),
        (
            "a list with a number in it",
            "field 2 holds the integer 1 beside the id",
            keep().with(2, Value::list([space.id().into(), Value::from(1u32)])),
            false,
        ),
    ] {
        judged(d, name, what, &sealed(ops(r)), valid);
    }
}

#[test]
fn what_is_refused_and_what_counts() {
    let a = ana();
    let mut d = Doc::new(
        "judged.json",
        "entries refused, invalid and valid",
        "Entries of an identity log and of a space that the specification refuses, keeps and \
         counts for nothing, or counts, each for one reason its `what` gives (D359): \
         identity.md#entries and #operations, spaces.md#entries-and-sealed-entries and \
         #control-operations. The log is Ana's of [identity.json](identity.json), as far as \
         the entry listing her admin device's space key, and the space that of \
         [space.json](space.json).",
    );
    refused_entries(&mut d, &a);
    held_logs(&mut d, &a);
    own_guardian(&mut d, &a);
    space_keys(&mut d, &a);
    space_entries(&mut d, &a);

    // read back, by this software's own readers
    let v = d.check();
    let values = |heading: &str| -> Vec<Json> {
        let mut all = v.json["sections"].as_array().unwrap().iter();
        let sec = all.find(|s| s["heading"] == heading).unwrap();
        sec["values"].as_array().unwrap().clone()
    };
    let bytes = |x: &Json| hex::decode(x.as_str().unwrap()).unwrap();
    for x in values("Entries of an identity") {
        let mut log = a.log.clone_for_vectors();
        let taken = log.insert_bytes(&bytes(&x["hex"]));
        assert_eq!(taken.is_ok(), x["valid"] == true, "{}", x["name"]);
        assert_eq!(log.state().valid.len() - a.log.state().valid.len(), {
            usize::from(x["valid"] == true)
        });
    }
    for x in values("Geneses of an identity") {
        let e = IdentityEntry::decode(&bytes(&x["hex"])).unwrap();
        let log = IdentityLog::from_genesis(e);
        assert_eq!(log.is_ok(), x["valid"] == true, "{}", x["name"]);
        match log {
            Ok(l) => assert_eq!(l.state().power(&a.root.fingerprint()), Some(Power::Root)),
            Err(e) => assert!(matches!(e, Error::BadGenesis(_))),
        }
    }
    for x in values("Bases and algorithms nobody knows") {
        let mut log = a.log.clone_for_vectors();
        for e in x["entries"].as_array().unwrap() {
            log.insert_bytes(&bytes(e)).unwrap();
        }
        let st = log.state();
        let held = st.unknown_base.is_some() || st.unknown_algorithm.is_some();
        assert_eq!(held, x["held"] == true, "{}", x["name"]);
    }
    let mut log = a.log.clone_for_vectors();
    let h = "Nobody guards themselves";
    let ids = ["the policy", "the recovery", "the confirmation"].map(|n| {
        let b = v.bytes(h, n);
        log.insert_bytes(&b).unwrap();
        IdentityEntry::decode(&b).unwrap().id()
    });
    let st = log.state();
    assert!(st.in_effect.contains(&ids[0]) && !st.in_effect.contains(&ids[1]));
    let roots: Vec<_> = st.roots.keys().copied().collect();
    assert_eq!(roots, [v.b32(h, "the root in effect")]);
    for x in values("Space keys") {
        let mut log = a.log.clone_for_vectors();
        for e in x["entries"].as_array().unwrap() {
            log.insert_bytes(&bytes(e)).unwrap();
        }
        let head = log.heads()[0];
        let st = log.state();
        let is = st.space_key_at(&a.phone.key(), &space_suite_1(), &head);
        assert_eq!(is.unwrap_or(&[]), bytes(&x["space_key"]), "{}", x["name"]);
    }
    for h in [
        "Entries of a space, malformed",
        "Entries of a space, invalid",
    ] {
        for x in values(h) {
            let (mut space, ..) = files_space(&a);
            let e = SealedEntry::decode(&bytes(&x["hex"])).unwrap();
            let taken = space.receive(e, &[]);
            assert_eq!(
                taken.is_ok(),
                x["valid"] == true || h.ends_with("invalid"),
                "{}",
                x["name"]
            );
            let valid = space.validity().valid.len() == 2;
            assert_eq!(valid, x["valid"] == true, "{}", x["name"]);
        }
    }
}
