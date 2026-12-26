//! Space suite 2 (core `suites/space-2.md`): a space whose entries are
//! signed with ML-DSA-44 space keys, each listed in its author's identity
//! log by `add_space_key` and named in a signature record by `BLAKE3` of
//! its bytes.
//!
//! Two people write and read one; an entry whose key its author's log does
//! not list yet is not stored, and is taken when it comes again (D207); what the suite refuses is refused (lengths,
//! another context, a changed byte, the other suite's record); the suite
//! is the genesis's; a successor in suite 2 of a suite 1 space is a move.

use cardinal_crypto::space2;
use cardinal_crypto::{HybridKeyPair, RecoveryPhrase};
use cardinal_encoding::{Record, SignedObject, Value};
use cardinal_identity::suites::{space_2_key_of, space_suite_1, space_suite_2};
use cardinal_identity::{Created, DeviceKeys, IdentityLog};
use cardinal_space::files;
use cardinal_space::group::{OWNER, WRITER};
use cardinal_space::{Error, Profile, SealedEntry, Space, SpaceOp, ROOT};

struct Person {
    log: IdentityLog,
    enc: HybridKeyPair,
    device: DeviceKeys,
}

fn person(n: u8) -> Person {
    let device = DeviceKeys::generate();
    let Created {
        log, encryption, ..
    } = IdentityLog::create_with(
        RecoveryPhrase::from_entropy(&[n; 32]),
        &device,
        HybridKeyPair::generate(),
    )
    .unwrap();
    Person {
        log,
        enc: encryption,
        device,
    }
}

/// Ana makes a group of `suite` with Ben in it.
fn a_group(suite: &[u8; 32], ana: &Person, ben: &Person) -> (Space, SealedEntry) {
    Space::create_in(
        suite,
        Profile::Core(4),
        &ana.log,
        &ana.device.space,
        &[ana.enc.public_key(), ben.enc.public_key()],
        vec![
            SpaceOp::add_member(ana.log.id(), OWNER),
            SpaceOp::add_member(ben.log.id(), WRITER),
        ],
        Some(1),
    )
    .unwrap()
}

fn sync(from: &Space, to: &mut Space, keys: &HybridKeyPair) {
    let mut ids: Vec<_> = from.dag().log_order().to_vec();
    ids.reverse(); // children before parents
    for id in ids {
        if !to.dag().contains(&id) {
            to.receive(from.sealed(&id).unwrap().clone(), &[keys])
                .unwrap();
        }
    }
}

/// `signed` with its one signature record replaced by `{1: key, 2: sig}`,
/// written as raw bytes: what someone else's software could send.
fn with_record(signed: &SignedObject, key: &[u8], sig: &[u8]) -> Vec<u8> {
    let list = [Value::from(
        Record::new().with(1, key.to_vec()).with(2, sig.to_vec()),
    )];
    Record::new()
        .with(0, 1u32)
        .with(1, signed.body().to_vec())
        .with(2, Value::list(list))
        .encode()
}

/// `suites/space-2.md`: the genesis names the suite, its one signature
/// record names the space key by `BLAKE3` of its bytes and holds 2,420
/// bytes of ML-DSA-44 under `cardinal space 2 entry`; both people write,
/// both judge the same.
#[test]
fn two_people_write_and_read_a_space_of_suite_2() {
    let (ana, ben) = (person(1), person(2));
    let two = space_suite_2();
    let (mut a, genesis) = a_group(&two, &ana, &ben);
    assert_eq!(a.suite(), Some(two));
    assert!(a.validity().is_valid(&a.id()), "its own genesis counts");
    let g = a.entry(&a.id()).unwrap();
    let start = g.ops()[0].record();
    assert_eq!(start.record(5).unwrap().bytes_n::<32>(3).unwrap(), two);
    let rec = &g.signed().signatures()[0];
    let ka = space_2_key_of(&ana.device.space);
    assert_eq!(rec.key, *blake3::hash(ka.public_key()).as_bytes());
    assert_eq!(rec.signature.len(), 2420);
    space2::verify(
        ka.public_key(),
        b"cardinal space 2 entry",
        &g.id(),
        &rec.signature,
    )
    .unwrap();
    assert_eq!(
        Record::new()
            .with(1, rec.key)
            .with(2, rec.signature.clone())
            .encode()
            .len(),
        2460,
        "a signature record, encoded, as the suite computes it"
    );

    let genesis = SealedEntry::decode(&genesis.encode()).unwrap();
    let mut b = Space::open_genesis(&genesis, &[&ben.enc], Some(ana.log.state())).unwrap();
    b.set_identity(ben.log.state());
    a.set_identity(ben.log.state());
    assert_eq!(b.suite(), Some(two));
    assert!(b.validity().is_valid(&b.id()));
    let (x, _) = a
        .write_entry(
            &ana.log,
            &ana.device.space,
            vec![files::create_folder(ROOT, "from ana")],
            Some(2),
        )
        .unwrap();
    let (y, _) = b
        .write_entry(
            &ben.log,
            &ben.device.space,
            vec![files::create_folder(ROOT, "from ben")],
            Some(3),
        )
        .unwrap();
    sync(&a, &mut b, &ben.enc);
    sync(&b, &mut a, &ana.enc);
    for s in [&a, &b] {
        assert!(s.validity().is_valid(&x) && s.validity().is_valid(&y));
        assert_eq!(s.validity().valid.len(), 3);
        assert_eq!(s.device_of_id(&y), Some(ben.device.key()));
    }
    assert_eq!(a.state().root_hash(), b.state().root_hash());
}

/// `suites/space-2.md#what-a-verifier-accepts`, point 2, and
/// `spaces.md#authors` (D207): a key the author's log as held does not
/// list is a signature that cannot be checked yet, and the entry is not
/// stored; offered again once the log lists the key, it is taken.
#[test]
fn an_entry_waits_for_the_log_that_lists_its_key() {
    let (ana, mut ben) = (person(3), person(4));
    let two = space_suite_2();
    // Ben's phone, added, and listing its suite 2 key only later
    let phone = DeviceKeys::generate();
    let asks = phone
        .request(&ben.log.id(), cardinal_identity::Power::Device)
        .unwrap();
    ben.log
        .add_key(&ben.device.signing, &asks, Some(&ben.enc))
        .unwrap();
    ben.log.list_space_key_in(&phone, &space_suite_1()).unwrap();
    let before = ben.log.state();
    ben.log.list_space_key_in(&phone, &two).unwrap();
    let (mut a, genesis) = a_group(&two, &ana, &ben);
    let mut b = Space::open_genesis(&genesis, &[&ben.enc], Some(ana.log.state())).unwrap();
    b.set_identity(ben.log.state());
    let (y, sealed) = b.write_entry(&ben.log, &phone.space, vec![], None).unwrap();
    a.set_identity(before);
    assert_eq!(
        a.receive(sealed.clone(), &[&ana.enc]),
        Err(Error::KeyNotListed(ben.log.id()))
    );
    assert!(!a.dag().contains(&y), "not stored");
    a.set_identity(ben.log.state());
    assert!(!a.dag().contains(&y));
    a.receive(sealed, &[&ana.enc]).unwrap();
    assert!(a.validity().is_valid(&y), "counts once it comes again");
    assert_eq!(a.device_of_id(&y), Some(phone.key()));
}

/// `suites/space-2.md#what-a-verifier-accepts`: wrong lengths are
/// malformed; a changed byte, or the signature under another context, is
/// not that entry where the key is listed, and never counts where it is
/// listed later; the other suite's record is malformed in this space.
#[test]
fn what_the_suite_refuses_is_refused() {
    let (ana, mut ben) = (person(7), person(8));
    let two = space_suite_2();
    let phone = DeviceKeys::generate();
    let asks = phone
        .request(&ben.log.id(), cardinal_identity::Power::Device)
        .unwrap();
    ben.log
        .add_key(&ben.device.signing, &asks, Some(&ben.enc))
        .unwrap();
    let before = ben.log.state();
    ben.log.list_space_key_in(&phone, &two).unwrap();
    let (mut a, genesis) = a_group(&two, &ana, &ben);
    let mut b = Space::open_genesis(&genesis, &[&ben.enc], Some(ana.log.state())).unwrap();
    b.set_identity(ben.log.state());
    a.set_identity(ben.log.state());
    let (y, _) = b
        .write_entry(&ben.log, &ben.device.space, vec![], None)
        .unwrap();
    let e = b.entry(&y).unwrap().clone();
    let signed = e.signed().clone();
    let rec = signed.signatures()[0].clone();
    let epoch = b.keyring().get(&e.epoch()).unwrap().clone();
    let send = |a: &mut Space, plaintext: Vec<u8>| {
        let s = SealedEntry::seal_bytes(plaintext, &epoch, None).unwrap();
        a.receive(s, &[&ana.enc])
    };
    let (fp, sig) = (rec.key, rec.signature.clone());
    let mut long = sig.clone();
    long.push(0);
    for s in [&long[..], &sig[..2419]] {
        let got = send(&mut a, with_record(&signed, &fp, s));
        assert!(matches!(got, Err(Error::Malformed(_))), "{got:?}");
    }
    let mut bad = sig.clone();
    bad[100] ^= 1;
    assert_eq!(
        send(&mut a, with_record(&signed, &fp, &bad)),
        Err(Error::BadSignature)
    );
    let kb = space_2_key_of(&ben.device.space);
    let other_ctx = kb.sign(b"cardinal space 2 call key", &y).unwrap();
    assert_eq!(
        send(&mut a, with_record(&signed, &fp, &other_ctx)),
        Err(Error::BadSignature)
    );
    // the same body signed in suite 1 is another entry, and of the wrong
    // suite for this space
    let mut s1 = SignedObject::from_body(signed.body().to_vec()).unwrap();
    ben.device.space.sign_object(&mut s1);
    let got = send(&mut a, s1.encode());
    assert!(matches!(got, Err(Error::Malformed(_))), "{got:?}");
    assert!(!a.dag().contains(&y));
    send(&mut a, signed.encode()).unwrap();
    assert!(a.validity().is_valid(&y));

    // D207: a copy with a garbage signature that comes first, while the
    // key is not listed, is not stored, and the real one, which has the
    // same id, counts when it comes; once the key is listed, the garbage
    // copy is refused, and never takes the real one's place.
    let (z, real) = b.write_entry(&ben.log, &phone.space, vec![], None).unwrap();
    let ez = b.entry(&z).unwrap().clone();
    let sz = ez.signed().clone();
    let mut bad = sz.signatures()[0].signature.clone();
    bad[7] ^= 0x40;
    let forged = with_record(&sz, &sz.signatures()[0].key, &bad);
    a.set_identity(before);
    assert_eq!(
        send(&mut a, forged.clone()),
        Err(Error::KeyNotListed(ben.log.id()))
    );
    assert!(!a.dag().contains(&z), "the forged copy is not stored");
    a.set_identity(ben.log.state());
    assert_eq!(send(&mut a, forged.clone()), Err(Error::BadSignature));
    a.receive(real, &[&ana.enc]).unwrap();
    assert!(a.validity().is_valid(&z), "the real copy counts");
    assert_eq!(send(&mut a, forged), Err(Error::BadSignature));
    assert!(a.validity().is_valid(&z));
}

/// The judge takes the suite from the genesis: in a space of suite 1 an
/// entry signed in suite 2 is malformed, and a suite 1 space's entries
/// stand for the device key their suite 1 space key is listed for.
#[test]
fn the_suite_is_the_genesiss() {
    let (ana, ben) = (person(9), person(10));
    let (mut a, _) = a_group(&space_suite_1(), &ana, &ben);
    let (mut s2, _) = a_group(&space_suite_2(), &ana, &ben);
    let (y, _) = s2
        .write_entry(&ana.log, &ana.device.space, vec![], None)
        .unwrap();
    let e = s2.entry(&y).unwrap().clone();
    // put the suite 2 entry's body in the suite 1 space: its own id is
    // another space's, so make it name this one
    let mut body = e.signed().inner().clone();
    body.insert(1, a.id());
    body.insert(2, Value::list([Value::from(a.id())]));
    body.insert(7, a.current_epoch().unwrap());
    let obj = SignedObject::new(body);
    let k = space_2_key_of(&ana.device.space);
    let mut obj2 = obj.clone();
    obj2.sign_with(&[k.fingerprint()], |_, id| {
        k.sign(b"cardinal space 2 entry", id).unwrap()
    });
    let epoch = a
        .keyring()
        .get(&a.current_epoch().unwrap())
        .unwrap()
        .clone();
    let s = SealedEntry::seal_bytes(obj2.encode(), &epoch, None).unwrap();
    let got = a.receive(s, &[&ana.enc]);
    assert!(matches!(got, Err(Error::Malformed(_))), "{got:?}");
    let (x, _) = a
        .write_entry(&ana.log, &ana.device.space, vec![], None)
        .unwrap();
    assert!(a.validity().is_valid(&x));
    assert_eq!(a.device_of_id(&x), Some(ana.device.key()));
}

/// A successor of a space of suite 1 in suite 2, by its owner, is a suite
/// move (D190); one of suite 2 in suite 1 is not, and nothing here writes
/// one (`suites/space-2.md#what-it-replaces`).
#[test]
fn a_successor_in_suite_2_of_a_suite_1_space_is_a_move() {
    let (ana, ben) = (person(13), person(14));
    let (one, two) = (space_suite_1(), space_suite_2());
    let (a, _) = a_group(&one, &ana, &ben);
    let from = cardinal_space::entry::Succession {
        succeeds: Some(a.id()),
        initial_state: Some(Record::new()),
        cut: a.heads(),
        ..Default::default()
    };
    let made = |suite: &[u8; 32]| {
        Space::create_successor_in(
            suite,
            (
                Profile::Core(4),
                &from,
                cardinal_space::EpochKey::generate(),
                cardinal_space::State::new(Profile::Core(4)),
            ),
            &ana.log,
            &ana.device.space,
            &[ana.enc.public_key()],
            vec![SpaceOp::add_member(ana.log.id(), OWNER)],
            None,
        )
        .unwrap()
        .0
    };
    let moved = made(&two);
    assert_eq!(moved.suite(), Some(two));
    assert!(moved.validity().is_valid(&moved.id()));
    assert!(cardinal_space::succession::is_move(&a, &moved));
    let same = made(&one);
    assert!(!cardinal_space::succession::is_move(&a, &same));
    assert!(!cardinal_space::succession::is_move(&moved, &made(&one)));
}

/// D190 M1-M3 (`spaces.md#moving-to-a-stronger-suite`), as
/// `Space::successor` reads what the successors say of themselves: a move
/// stands over a successor a `succeed` names, smaller id or not, and needs
/// no `succeed`; of ordinary successors, one that leads to a move stands
/// over one that does not, counting only one written by the owner and
/// naming the owner.
#[test]
fn a_suite_move_stands_over_every_successor_named_in_the_old_suite() {
    use cardinal_space::Successor;
    let (ana, ben) = (person(15), person(16));
    let (one, two) = (space_suite_1(), space_suite_2());
    let (mut a, _) = a_group(&one, &ana, &ben);
    let succ = |suite: &[u8; 32], who: &Person| {
        let from = cardinal_space::entry::Succession {
            succeeds: Some(a.id()),
            initial_state: Some(Record::new()),
            cut: a.heads(),
            ..Default::default()
        };
        Space::create_successor_in(
            suite,
            (
                Profile::Core(4),
                &from,
                cardinal_space::EpochKey::generate(),
                cardinal_space::State::new(Profile::Core(4)),
            ),
            &who.log,
            &who.device.space,
            &[who.enc.public_key()],
            vec![SpaceOp::add_member(who.log.id(), OWNER)],
            None,
        )
        .unwrap()
        .0
    };
    let (s1, s2, mv) = (succ(&one, &ana), succ(&one, &ana), succ(&two, &ana));
    let (s1, s2) = if s1.id() < s2.id() {
        (s1, s2)
    } else {
        (s2, s1)
    };
    // two of Ana's devices each name one before hearing of the other
    let op = |s: &Space| vec![SpaceOp::succeed_naming(s.id(), &[], [0; 32])];
    let (x1, _) = a
        .write_entry(&ana.log, &ana.device.space, op(&s1), None)
        .unwrap();
    a.write_concurrent(&ana.log, &ana.device.space, &[x1], op(&s2), None)
        .unwrap();
    assert_eq!(a.successors_named(), vec![s1.id(), s2.id()]);
    // with nothing said of the successors, the smallest named stands
    assert_eq!(a.successor(), Some(s1.id()));
    // M1, M2: the move stands, whatever its id
    let facts = |leads2: bool| {
        let mut f2 = Successor::of(&s2).unwrap();
        f2.leads = leads2;
        vec![Successor::of(&s1).unwrap(), f2]
    };
    let mut with_move = facts(false);
    with_move.push(Successor::of(&mv).unwrap());
    a.set_successors(with_move);
    assert_eq!(a.moves(), vec![mv.id()]);
    assert_eq!(a.successor(), Some(mv.id()));
    assert!(a.leads());
    // M3: no move here, but one past s2
    a.set_successors(facts(true));
    assert_eq!(a.successor(), Some(s2.id()));
    assert!(a.leads());
    // a hand-on that leads to a move counts for nothing
    let mut handed = facts(true);
    handed[1].owner = Some(ben.log.id());
    a.set_successors(handed);
    assert_eq!(a.successor(), Some(s1.id()));
    // a "move" written by someone else is no move
    let mut forged = facts(false);
    let mut m = Successor::of(&mv).unwrap();
    m.author = ben.log.id();
    forged.push(m);
    a.set_successors(forged);
    assert!(a.moves().is_empty());
    assert_eq!(a.successor(), Some(s1.id()));
}

/// Sizes and times for the report: one entry, the same in each suite, its
/// encoded and sealed sizes, and the median time to sign one (verified
/// before release) and to check one; and a call key statement's. Run by
/// hand in a release build: `cargo test --release -p cardinal-space --test
/// suite2 measure -- --ignored --nocapture`.
#[test]
#[ignore]
fn measure() {
    use cardinal_space::{EpochKey, SealedEntry, SpaceEntryBuilder};
    use std::time::Instant;
    let device = cardinal_crypto::SigningKey::from_seed(&[4; 32]);
    let k2 = space_2_key_of(&device);
    let epoch = EpochKey::from_bytes([6; 32]);
    let median = |mut v: Vec<f64>| {
        v.sort_by(|a, b| a.partial_cmp(b).unwrap());
        v[v.len() / 2]
    };
    for (name, suite) in [("suite 1", space_suite_1()), ("suite 2", space_suite_2())] {
        let build = || {
            SpaceEntryBuilder::new([1; 32], &[[2; 32]], [3; 32], [5; 32], epoch.id())
                .op(files::create_folder(ROOT, &"n".repeat(170)))
                .time(1_765_000_000_000)
                .in_suite(suite)
        };
        let mut sign = Vec::new();
        let mut e = None;
        for _ in 0..201 {
            let t = Instant::now();
            e = Some(build().sign(&device).unwrap());
            sign.push(t.elapsed().as_secs_f64() * 1e3);
        }
        let e = e.unwrap();
        let bytes = e.encode();
        let sealed = SealedEntry::seal(&e, &epoch, None).unwrap().encode();
        let mut check = Vec::new();
        for _ in 0..201 {
            let t = Instant::now();
            let x = cardinal_space::SpaceEntry::decode(&bytes).unwrap();
            assert!(x.verifies_under(k2.public_key()) || !x.signed_in_suite_2());
            check.push(t.elapsed().as_secs_f64() * 1e3);
        }
        eprintln!(
            "{name}: entry {} bytes, sealed {} bytes; sign {:.3} ms, decode and check {:.3} ms",
            bytes.len(),
            sealed.len(),
            median(sign),
            median(check)
        );
    }
}
