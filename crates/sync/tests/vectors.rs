//! Generates and checks `vectors/sync.json`, and checks that this
//! implementation reproduces the vectors of `sync.md#vectors` exactly.
//!
//! Run with `CARDINAL2_WRITE_VECTORS=1` to rewrite the file after an
//! intentional change; otherwise the test fails if the file differs from
//! what this implementation produces.

use cardinal_encoding::{Record, Value};
use cardinal_sync::exchange::{Opener, Responder, Step, Tuning};
use cardinal_sync::riblt::{check_of, indices, pack, Decoder, Encoder};
use cardinal_sync::{
    identity_log_label, Answer, BlobReply, BlobRequest, Body, Id, MemSet, Message, Status, Stripe,
    Symbols,
};
use serde_json::{json, Value as Json};

fn check_or_write(name: &str, value: Json) {
    let text = serde_json::to_string_pretty(&value).unwrap() + "\n";
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../vectors")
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

/// `BLAKE3("cardinal test vector " || label)`.
fn fixed32(label: &str) -> Id {
    let mut h = blake3::Hasher::new();
    h.update(b"cardinal test vector ");
    h.update(label.as_bytes());
    *h.finalize().as_bytes()
}

/// The label and ids of `sync.md#vectors`.
fn spec_label() -> Id {
    *blake3::hash(b"cardinal test vector riblt label").as_bytes()
}

fn spec_id(n: u32) -> Id {
    *blake3::hash(format!("cardinal test vector riblt id {n}").as_bytes()).as_bytes()
}

// sync.md#vectors, as the specification prints them.
const LABEL: &str = "df40356e3102b801e6ecbfa98e8c7a3d9d76d5c441cba4d9b38d2c2ed7fca3a1";
const IDS: [(&str, u64); 7] = [
    (
        "63533892b7a3523f0e155771e75d602bb4ec8130ee644774006a5a2bb13f2097",
        16955488146920075517,
    ),
    (
        "d845d932a32fc2b3ec7c1f8ee0b495b975521e28481827bfbaf43e4db9d5185a",
        16317021827604261285,
    ),
    (
        "462fbcd5c339464925f17ae2af68642ac14b12214cda9f6a4a091629b707d737",
        6705038660145969881,
    ),
    (
        "9b7c46959e4fcbe38ddb4f3deda3fe3b0352b916424bbe8e89effd867d895735",
        647688722153515161,
    ),
    (
        "e6c2e6b513e488d0a8f7fbeec54f6b3b2e60c76c073efb59a89ff49158d72954",
        11622722418332666474,
    ),
    (
        "9c396224dc476fb8132f868014f678fca11549bdf15bada4262f262c21d4e4a5",
        6556036869070279949,
    ),
    (
        "01e9666a256c91061d4e19f469020a4e58629d5951bd974767a2b59f81a8a15d",
        2634833303312562229,
    ),
];
const INDICES: [(u64, &[u64]); 3] = [
    (0, &[0, 6442450943]),
    (1, &[0, 1, 2, 3, 6, 11, 19, 44]),
    (8393710235039378019, &[0, 1, 6, 49, 98, 131, 166, 210]),
];
const ID0_INDICES: [u64; 8] = [0, 2, 3, 6, 8, 168, 317, 478];
const ID1_INDICES: [u64; 8] = [0, 1, 3, 40, 65, 120, 121, 125];
const SYMBOLS: [(&str, &str, &str); 8] = [
    (
        "8087fd555a1e95f6e2b486ce806d04b82dc7f343afd3ba76d1e77b589ab3919b",
        "72812f58656680fd",
        "05",
    ),
    (
        "e3d4c5c7edbdc7c9eca1d1bf67306493992b727341b7fd02d18d21732b8cb10c",
        "8ff1abeec798cd16",
        "04",
    ),
    (
        "257c8447749a14762be42d934835040175a79311a2bed81e4a634c020638f7a0",
        "248ac64180eb40b6",
        "02",
    ),
    (
        "8087fd555a1e95f6e2b486ce806d04b82dc7f343afd3ba76d1e77b589ab3919b",
        "72812f58656680fd",
        "05",
    ),
    (
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000",
        "00",
    ),
    (
        "a0ed5a60d0ddce998d06810c6a270f11ef2bd54d4be46433e296e2b8efd0fe63",
        "b3f0f25c572141fc",
        "02",
    ),
    (
        "c3be62f2677e9ca68313d67d8d7a6f3a5bc7547da5802347e2fcb8935eefdef4",
        "4e8076eaf5df0c17",
        "03",
    ),
    (
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000",
        "00",
    ),
];
const FIRST_TURN: &str = "450030018202df40356e3102b801e6ecbfa98e8c7a3d9d76d5c441cba4d9b38d\
2c2ed7fca3a10228030004b20f8087fd555a1e95f6e2b486ce806d04b82dc7f3\
43afd3ba76d1e77b589ab3919b72812f58656680fd05e3d4c5c7edbdc7c9eca1\
d1bf67306493992b727341b7fd02d18d21732b8cb10c8ff1abeec798cd160425\
7c8447749a14762be42d934835040175a79311a2bed81e4a634c020638f7a024\
8ac64180eb40b6028087fd555a1e95f6e2b486ce806d04b82dc7f343afd3ba76\
d1e77b589ab3919b72812f58656680fd05000000000000000000000000000000\
0000000000000000000000000000000000000000000000000000a0ed5a60d0dd\
ce998d06810c6a270f11ef2bd54d4be46433e296e2b8efd0fe63b3f0f25c5721\
41fc02060807000808";

fn unhex<const N: usize>(s: &str) -> [u8; N] {
    hex::decode(s).unwrap().try_into().unwrap()
}

fn answer(status: Status, ids: Vec<Id>) -> Message {
    Message::Answer(Answer {
        label: spec_label(),
        status,
        ids,
        last: true,
    })
}

/// The record a message is, in the specification's diagnostic notation's
/// terms: the same record as `m`.
fn same_record(m: &Message, r: Record) {
    assert_eq!(m.to_record(), r);
    assert_eq!(Message::decode(&r.encode()).unwrap(), *m);
}

#[test]
fn the_specifications_vectors() {
    let label = spec_label();
    assert_eq!(hx(label), LABEL);
    for (n, (hex_id, check)) in IDS.iter().enumerate() {
        let id = spec_id(n as u32);
        assert_eq!(hx(id), *hex_id, "id{n}");
        assert_eq!(check_of(&label, &id), *check, "id{n}'s check");
    }
    for (check, want) in INDICES {
        assert_eq!(
            indices(check, u64::MAX)[..want.len()],
            *want,
            "check {check}"
        );
    }
    // The first check's sequence stops after its second index: the next
    // step reaches 2^60.
    assert_eq!(indices(0, u64::MAX), vec![0, 6442450943]);
    assert_eq!(indices(IDS[0].1, 479), ID0_INDICES);
    assert_eq!(indices(IDS[1].1, 126), ID1_INDICES);

    let five: MemSet = (0..5).map(spec_id).collect();
    let syms = Encoder::new(&label, &five).produce_n(8);
    for (i, (s, (sum, check, count))) in syms.iter().zip(SYMBOLS).enumerate() {
        assert_eq!(hx(s.sum), sum, "symbol {i}'s sum");
        assert_eq!(hx(s.check.to_le_bytes()), check, "symbol {i}'s check");
        assert_eq!(
            hx(cardinal_encoding::varint(s.count as u64)),
            count,
            "symbol {i}'s count"
        );
    }

    // The exchange: the opener holds id0 to id4, the responder id2 to id6.
    // The opener's first turn, six symbols and stripe 0 of 1, encodes as
    // the specification prints it.
    let other: MemSet = (2..7).map(spec_id).collect();
    let (mut opener, first) = Opener::symbols(label, five.clone(), None, 6, Some(Stripe::ALL));
    assert_eq!(first.len(), 1);
    assert_eq!(hx(first[0].encode()), FIRST_TURN);
    // The responder answers `more` for two (its choice; this one's weighs
    // lists, and for sets this small would list), and the opener sends
    // symbols 6 and 7.
    let more = answer(Status::More(2), vec![]);
    same_record(
        &more,
        Record::new()
            .with(0, 7u64)
            .with(1, label)
            .with(2, 1u64)
            .with(3, 2u64)
            .with(5, 1u64),
    );
    let Step::Send(turn) = opener.on_message(&more).unwrap() else {
        panic!("no more symbols")
    };
    assert_eq!(turn.len(), 1);
    same_record(
        &turn[0],
        Record::new()
            .with(0, 6u64)
            .with(1, label)
            .with(2, 5u64)
            .with(3, 6u64)
            .with(4, pack(&syms[6..8]))
            .with(6, 1u64),
    );
    // Taken one at a time, the symbols decode with symbol 7 and not before.
    let mut dec = Decoder::new(&label, &other);
    for (i, s) in syms.iter().enumerate() {
        dec.add(*s);
        dec.decode(&other).unwrap();
        assert_eq!(dec.is_decoded(), i == 7, "after symbol {i}");
    }
    let mut lack = dec.remote().to_vec();
    let mut they_lack = dec.local().to_vec();
    lack.sort();
    they_lack.sort();
    assert_eq!(lack, vec![spec_id(0), spec_id(1)]);
    let mut five_six = vec![spec_id(5), spec_id(6)];
    five_six.sort();
    assert_eq!(they_lack, five_six);
    // And a responder sent the opener's ids (as this opener sends them for
    // a set this small) finds the same.
    let mut responder = Responder::new(label, other.clone(), Tuning::default());
    let (_, eight) = Opener::new(label, five.clone(), None, 6, Some(Stripe::ALL));
    let Step::Difference {
        lack: l2,
        they_lack: t2,
        stripe,
    } = responder.on_message(&eight[0]).unwrap()
    else {
        panic!("a list did not find the difference")
    };
    assert_eq!((&l2, &t2, stripe), (&lack, &they_lack, Some(Stripe::ALL)));
    // It asks for id0 and id1, pushes id5 and id6, and says nothing is
    // left.
    let answer_msgs = responder.answer(lack.clone(), they_lack.clone());
    let ids = |v: &[Id]| Value::List(v.iter().map(|i| Value::from(*i)).collect());
    assert_eq!(answer_msgs.len(), 2);
    same_record(
        &answer_msgs[0],
        Record::new()
            .with(0, 7u64)
            .with(1, label)
            .with(2, 4u64)
            .with(4, ids(&[unhex::<32>(IDS[0].0), unhex::<32>(IDS[1].0)]))
            .with(5, 1u64),
    );
    same_record(
        &answer_msgs[1],
        Record::new()
            .with(0, 7u64)
            .with(1, label)
            .with(2, 0u64)
            .with(5, 1u64),
    );
    // Stripe 1 of 2: only id6, whose first byte is odd, is pushed; decoded
    // lists id5.
    let half = Stripe {
        index: 1,
        of: 2,
        at_most: None,
    };
    let pushed: Vec<Id> = they_lack
        .iter()
        .filter(|i| half.holds(i))
        .copied()
        .collect();
    assert_eq!(pushed, vec![spec_id(6)]);
    let rest = answer(Status::Decoded, vec![spec_id(5)]);
    same_record(
        &rest,
        Record::new()
            .with(0, 7u64)
            .with(1, label)
            .with(2, 0u64)
            .with(4, ids(&[unhex::<32>(IDS[5].0)]))
            .with(5, 1u64),
    );
    // A device that holds nothing.
    let (_, empty) = Opener::new(label, MemSet::new(), None, 6, Some(Stripe::ALL));
    same_record(
        &empty[0],
        Record::new()
            .with(0, 6u64)
            .with(1, label)
            .with(2, 0u64)
            .with(5, Value::List(vec![]))
            .with(6, 1u64)
            .with(7, 0u64)
            .with(8, 1u64),
    );
}

/// Where a copy of the specification is at hand, every hex string above is
/// in its Vectors section.
#[test]
fn the_vectors_are_the_specifications() {
    let core = std::env::var_os("CARDINAL2_CORE")
        .map(std::path::PathBuf::from)
        .or_else(|| {
            let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../core");
            p.exists().then_some(p)
        });
    let Some(core) = core else {
        assert!(
            std::env::var_os("CARDINAL2_TEST_STRICT").is_none(),
            "no specification checkout (CARDINAL2_CORE)"
        );
        eprintln!("skipping: no specification checkout (CARDINAL2_CORE)");
        return;
    };
    let text = std::fs::read_to_string(core.join("spec/sync.md")).unwrap();
    let vectors = &text[text.find("## Vectors").expect("a Vectors section")..];
    let flat: String = vectors.split_whitespace().collect();
    assert!(vectors.contains(LABEL));
    for (id, check) in IDS {
        assert!(vectors.contains(&format!("{id}  {check}")), "{id}");
    }
    for (sum, check, count) in SYMBOLS {
        assert!(
            vectors.contains(&format!("{sum}  {check}  {count}")),
            "{sum}"
        );
    }
    assert!(flat.contains(FIRST_TURN), "the first turn");
}

#[test]
fn sync_vectors() {
    let ids: Vec<Id> = (0..40).map(|i| fixed32(&format!("sync id {i}"))).collect();
    let label = fixed32("sync label");
    let objects = Message::Objects {
        label,
        objects: vec![b"object one".to_vec(), b"object two".to_vec()],
    };
    let request = BlobRequest {
        ids: vec![ids[0], ids[1]],
    };
    let reply_blob = request.serve(|id| (*id == ids[0]).then(|| b"ciphertext".to_vec()));

    // sync.md#vectors, as data.
    let rl = spec_label();
    let five: MemSet = (0..5).map(spec_id).collect();
    let other: MemSet = (2..7).map(spec_id).collect();
    let syms = Encoder::new(&rl, &five).produce_n(8);
    let (mut opener, first) = Opener::symbols(rl, five.clone(), None, 6, Some(Stripe::ALL));
    let more = answer(Status::More(2), vec![]);
    let Step::Send(turn) = opener.on_message(&more).unwrap() else {
        panic!()
    };
    let mut responder = Responder::new(rl, other, Tuning::default());
    let (_, eight) = Opener::new(rl, five.clone(), None, 6, Some(Stripe::ALL));
    let Step::Difference {
        lack, they_lack, ..
    } = responder.on_message(&eight[0]).unwrap()
    else {
        panic!()
    };
    let answered = responder.answer(lack, they_lack);
    let (_, empty) = Opener::new(rl, MemSet::new(), None, 6, Some(Stripe::ALL));
    let stripe_1_of_2 = answer(Status::Decoded, vec![spec_id(5)]);
    let capped = Message::Symbols(Symbols {
        label: rl,
        count: 0,
        body: Body::Ids(vec![]),
        end: true,
        stripe: Some(Stripe {
            index: 2,
            of: 3,
            at_most: Some(65_536),
        }),
    });

    let mut vectors = json!({
            "description": "Sync (sync.md). Rateless reconciliation: the label is BLAKE3(\"cardinal test vector riblt label\"), id n is BLAKE3(\"cardinal test vector riblt id n\"), each id's check the first 8 bytes of BLAKE3.keyed_hash(label, id) as a little-endian u64. Indices are each check's first, from 0, while below 2^60. Symbols are of the set of id0 to id4: sum, check (8 bytes little-endian), count (a varint). The exchange: the opener holds id0 to id4, the responder id2 to id6; six symbols do not decode, eight do (sync.md#vectors). Other ids are BLAKE3(\"cardinal test vector \" || \"sync id {i}\"). Messages are canonical encodings.",
            "riblt": {
                "label": hx(rl),
                "ids": (0..7).map(|n| json!({
                    "id": hx(spec_id(n)),
                    "check": check_of(&rl, &spec_id(n)).to_string(),
                })).collect::<Vec<_>>(),
                "indices": [
                    {"check": "0", "indices": indices(0, u64::MAX)},
                    {"check": "1", "indices": indices(1, 45)},
                    {"check": "8393710235039378019", "indices": indices(8393710235039378019, 211)},
                    {"check": check_of(&rl, &spec_id(0)).to_string(), "indices": indices(check_of(&rl, &spec_id(0)), 479)},
                    {"check": check_of(&rl, &spec_id(1)).to_string(), "indices": indices(check_of(&rl, &spec_id(1)), 126)},
                ],
                "symbols_of_id0_to_id4": syms.iter().map(|s| hx(pack(std::slice::from_ref(s)))).collect::<Vec<_>>(),
                "exchange": {
                    "first_turn": hx(first[0].encode()),
                    "more_2": hx(more.encode()),
                    "symbols_6_and_7": hx(turn[0].encode()),
                    "push_me_id0_id1": hx(answered[0].encode()),
                    "decoded_nothing_left": hx(answered[1].encode()),
                    "decoded_with_stripe_1_of_2": hx(stripe_1_of_2.encode()),
                    "holds_nothing": hx(empty[0].encode()),
                    "holds_nothing_stripe_2_of_3_at_most_64k": hx(capped.encode()),
                },
            },
            "identity_log_label": {
                "identity": hx(fixed32("identity")),
                "label": hx(identity_log_label(&fixed32("identity"))),
            },
            "messages": {
                "want": hx(Message::Want { label, ids: vec![ids[0], ids[1]] }.encode()),
                "objects": hx(objects.encode()),
                "heads": hx(Message::Heads { label, ids: vec![ids[2]] }.encode()),
                "blob_request": hx(request.encode()),
                "blob_reply": hx(BlobReply::encode(&reply_blob)),
            },
    });
    // every message and every turn of the exchange is an encoding: its
    // text rendering beside it, for people
    for path in [&["messages"][..], &["riblt", "exchange"][..]] {
        let obj = path.iter().fold(&mut vectors, |v, k| &mut v[*k]);
        let map = obj.as_object_mut().unwrap();
        let texts: Vec<(String, Json)> = map
            .iter()
            .map(|(k, v)| {
                (
                    format!("{k}_text"),
                    Json::from(tx(hex::decode(v.as_str().unwrap()).unwrap())),
                )
            })
            .collect();
        map.extend(texts);
    }
    check_or_write("sync.json", vectors);
}
