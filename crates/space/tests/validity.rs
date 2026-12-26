//! Property: the native evaluation of a space agrees with the normative
//! `space` program of `model/rules.md`, on random histories with several
//! people, an owner or none, admins who add, removed devices, stale heads,
//! witnesses, `keep` ops, successions, thieves who write with a device's key
//! after it is removed, strangers who were never added, entries whose body
//! someone signed with a key of their own, which are other entries, and
//! entries their author signed twice, which are one entry in two forms.
//!
//! Three things are checked on each history:
//!
//! - entries arriving in log order with every identity log held;
//! - entries arriving in a random order, compared with the program on what
//!   has arrived at random points on the way;
//! - entries arriving in a random order while identity logs arrive late and
//!   change, so that signatures start and stop counting under entries that
//!   are already judged.
//!
//! A fourth test takes the same histories through [`Space`], sealed, and
//! checks the state, the valid heads and the current epoch it keeps as it
//! goes against ones worked out from nothing.

use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use cardinal_crypto::{DeviceKey, HybridKeyPair, RecoveryPhrase, RootKey, SigningKey};
use cardinal_encoding::{ObjectSignature, Record, Value};
use cardinal_identity::dag::{Dag, Inserted};
use cardinal_identity::{
    Created, DeviceKeys, EntryBuilder, EntryId, IdentityEntry, IdentityLog, IdentityOp,
    IdentityState, Power,
};
use cardinal_space::entry::{ADMIN, OWNER, READER, WRITER};
use cardinal_space::validity::{by_rules, Judge, Validity};
use cardinal_space::{
    group, reach_node_id, EpochKey, NodeKind, Profile, SealedEntry, Space, SpaceEntry,
    SpaceEntryBuilder, SpaceOp, State, ROOT,
};
use proptest::prelude::*;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }

    fn pick<'a, T>(&mut self, of: &'a [T]) -> &'a T {
        &of[self.below(of.len())]
    }
}

const PEOPLE: usize = 5; // Ana, Ben, Cy, Dee, and Eve, whom nobody honest adds
const ANA: usize = 0;
const BEN: usize = 1;
const EVE: usize = 4;

/// The people as they start out, made once: an identity each, with an admin
/// key and two device keys. Each history starts from a copy.
struct Seeds {
    logs: Vec<Vec<Vec<u8>>>,
    keys: Vec<KeySeeds>,
}

/// For each key of a person: the seed of its ML-DSA-44 key, and of its
/// space key.
type KeySeeds = [([u8; 32], [u8; 32]); 3];

fn seeds() -> &'static Seeds {
    static SEEDS: OnceLock<Seeds> = OnceLock::new();
    SEEDS.get_or_init(|| {
        let made: Vec<_> = std::thread::scope(|s| {
            let all: Vec<_> = (0..PEOPLE).map(|n| s.spawn(move || seed_of(n))).collect();
            all.into_iter().map(|t| t.join().unwrap()).collect()
        });
        let (logs, keys) = made.into_iter().unzip();
        Seeds { logs, keys }
    })
}

/// Person `n`'s log and the seeds of its keys.
fn seed_of(n: usize) -> (Vec<Vec<u8>>, KeySeeds) {
    let d0 = DeviceKeys::generate();
    let Created { mut log, .. } = IdentityLog::create_with(
        RecoveryPhrase::from_entropy(&[n as u8 + 40; 32]),
        &d0,
        HybridKeyPair::generate(),
    )
    .unwrap();
    let mut mine = [(*d0.signing.seed(), *d0.space.seed()); 3];
    for slot in mine.iter_mut().skip(1) {
        let d = DeviceKeys::generate();
        let request = d.request(&log.id(), Power::Device).unwrap();
        log.add_key(&d0.signing, &request, None).unwrap();
        log.list_space_key(&d).unwrap();
        *slot = (*d.signing.seed(), *d.space.seed());
    }
    (log.entries().map(|e| e.encode()).collect(), mine)
}

struct Person {
    log: IdentityLog,
    /// Each key's space key of space suite 1, which signs in spaces.
    keys: Vec<SigningKey>,
    /// The device and admin keys themselves, which sign in the log.
    ids: Vec<DeviceKey>,
    /// The log as it was evaluated each time it changed, oldest first.
    was: Vec<Arc<IdentityState>>,
}

fn people() -> Vec<Person> {
    let s = seeds();
    (0..PEOPLE)
        .map(|n| {
            let mut entries = s.logs[n].iter().map(|b| IdentityEntry::decode(b).unwrap());
            let mut log = IdentityLog::from_genesis(entries.next().unwrap()).unwrap();
            let mut was = vec![log.state()];
            for e in entries {
                log.insert(e).unwrap();
                was.push(log.state());
            }
            Person {
                log,
                keys: s.keys[n]
                    .iter()
                    .map(|k| SigningKey::from_seed(&k.1))
                    .collect(),
                ids: s.keys[n]
                    .iter()
                    .map(|k| DeviceKey::from_seed(&k.0))
                    .collect(),
                was,
            }
        })
        .collect()
}

/// A history: the people, and the entries of one space in the order they
/// were written, the genesis first.
struct History {
    people: Vec<Person>,
    entries: Vec<SpaceEntry>,
    epoch: EpochKey,
    enc: &'static HybridKeyPair,
    genesis: SealedEntry,
}

fn member_key() -> &'static HybridKeyPair {
    static KEY: OnceLock<HybridKeyPair> = OnceLock::new();
    KEY.get_or_init(HybridKeyPair::generate)
}

fn folder() -> SpaceOp {
    SpaceOp::create(NodeKind::Uint(5), ROOT, "x", Record::new())
}

/// A `set` on the reach node of `who`: its own, if `who` writes it.
fn reach(who: &[u8; 32]) -> SpaceOp {
    SpaceOp::set(reach_node_id(who), 1, Some(Value::from("there")))
}

/// A `succeed` naming one of two successors, and in two of five handing the
/// space on, to someone or to nobody (field 5, D334).
fn some_succeed(rng: &mut Rng) -> SpaceOp {
    let to = [1 + rng.below(2) as u8; 32];
    match rng.below(5) {
        0 => SpaceOp::hand_on_naming(to, &[], [0; 32], Some([9; 32])),
        1 => SpaceOp::hand_on_naming(to, &[], [0; 32], None),
        _ => SpaceOp::succeed_naming(to, &[], [0; 32]),
    }
}

fn history(seed: u64, steps: usize) -> History {
    let mut rng = Rng(seed | 1);
    let mut people = people();
    let id = |p: &Person| p.log.id();
    let (ana, ben, cy) = (id(&people[0]), id(&people[1]), id(&people[2]));
    let latest = |p: &Person| *p.log.dag().log_order().last().unwrap();

    // The genesis: Ana's alone, or shared with Ben and no owner, or one of
    // the shapes no space can start from.
    let shape = rng.below(100);
    let ownerless = (60..88).contains(&shape);
    let profile = if ownerless {
        Profile::RELATIONSHIP
    } else {
        group::GROUP
    };
    let start = SpaceOp::start(profile);
    let add = SpaceOp::add_member;
    let mut ops = match shape {
        0..=44 => vec![start, add(ana, OWNER)],
        45..=54 => vec![start, add(ana, OWNER), add(ben, ADMIN), folder()],
        55..=59 => vec![start, add(ana, OWNER), add(ana, WRITER), add(cy, READER)],
        60..=79 => vec![start, add(ana, WRITER), add(ben, WRITER), folder()],
        80..=87 => vec![start, add(ana, WRITER), add(ben, READER), add(cy, READER)],
        88 => vec![start, add(ana, OWNER), add(ben, OWNER)],
        89 => vec![start, add(ana, WRITER), add(ben, OWNER)],
        90 => vec![start, add(ana, WRITER), add(ben, ADMIN)],
        91 => vec![start, add(ben, WRITER)],
        92 => vec![start, add(ana, OWNER), add(ana, OWNER)],
        93 => vec![start.clone(), start, add(ana, OWNER)],
        94 => vec![
            start,
            add(ana, OWNER),
            SpaceOp::succeed_naming([7; 32], &[], [0; 32]),
        ],
        95 => vec![start, add(ana, OWNER), add(ben, 7)],
        96 => vec![start, add(ana, READER), add(ben, READER), folder()],
        97 => vec![start, add(ana, WRITER), add(ben, WRITER), retired(6)],
        // (a genesis with no `start` names no protocol record: malformed,
        // never made; `entry.rs`'s tests)
        _ => vec![
            start,
            add(ana, OWNER),
            SpaceOp::from_record(Record::new().with(0, 20u32)),
        ],
    };
    if rng.chance(8) {
        // a successor's genesis: kept, never witnessed
        // fields 3, 4, 6 and 8 all, or none (D168)
        let from = cardinal_space::entry::Succession {
            succeeds: Some([9; 32]),
            initial_state: Some(Record::new().with(1, vec![9u8; 32])),
            ..Default::default()
        };
        ops[0] = SpaceOp::start_with(profile, cardinal_space::entry::draft_protocol(), &from);
    }
    if rng.chance(15) {
        ops.push(reach(&ana));
    }
    let epoch = EpochKey::generate();
    let enc = member_key();
    let wraps = vec![epoch.wrap(enc.public_key())];
    // mostly by her admin key; sometimes by a device that may be removed
    let signer = if rng.chance(75) { 0 } else { 1 + rng.below(2) };
    let g = SpaceEntryBuilder::genesis(ana, latest(&people[ANA]), epoch.id())
        .ops(ops)
        .wraps(&wraps)
        .sign(&people[ANA].keys[signer])
        .unwrap();
    let genesis = SealedEntry::seal(&g, &epoch, Some(wraps)).unwrap();
    let space = g.id();

    let mut dag: Dag<SpaceEntry> = Dag::new();
    dag.insert(space, vec![], g.clone());
    let mut entries = vec![g];
    let mut removed = [[false; 3]; PEOPLE];
    let mut forked = [false; PEOPLE];
    for step in 0..steps {
        if rng.chance(3) {
            // A phrase thief and the person each replace the root, neither
            // knowing of the other: with no guardians, the identity is
            // frozen, and an entry citing a head past either replacement
            // is held (D146).
            let p = rng.below(PEOPLE);
            if !forked[p] {
                let person = &mut people[p];
                let order = person.log.dag().log_order();
                let at = [*order.last().unwrap(), order[rng.below(order.len())]];
                for (i, parent) in at.iter().enumerate() {
                    fork_root(&mut person.log, p, 100 + 2 * p as u8 + i as u8, parent);
                }
                assert!(person.log.state().frozen);
                person.was.push(person.log.state());
                forked[p] = true;
            }
            continue;
        }
        if rng.chance(9) {
            // a device is removed, at the heads of its log or from an old
            // point in it
            let p = rng.below(PEOPLE);
            let k = 1 + rng.below(2);
            if !removed[p][k] {
                let person = &mut people[p];
                let key = person.ids[k].fingerprint();
                if rng.chance(70) {
                    person.log.remove_key(&person.ids[0], &key).unwrap();
                } else {
                    let order = person.log.dag().log_order();
                    let at = order[rng.below(order.len())];
                    let e = EntryBuilder::new(person.log.id(), &[at])
                        .op(IdentityOp::remove_key(key))
                        .sign(&person.ids[0])
                        .unwrap();
                    person.log.insert(e).unwrap();
                }
                person.was.push(person.log.state());
                removed[p][k] = true;
            }
            continue;
        }
        if entries.len() > 1 && rng.chance(5) {
            let e = &entries[1 + rng.below(entries.len() - 1)];
            let all_keys = people.iter().flat_map(|p| p.keys.iter());
            let signer = all_keys.clone().find(|k| k.public_key() == e.signer());
            if let (Some(signer), true) = (signer, rng.chance(50)) {
                // Its author signs an entry again: the same entry, with the
                // same id, in another signed form.
                // The salt drawn may be the one it was signed with already,
                // where it was itself signed again here: the next one is
                // taken then, so that the form is another.
                let mut b = rng.below(250) as u8;
                let again = loop {
                    let mut obj = e.signed().clone();
                    let signature = signer.sign_salted(&obj.signing_message(), &[b; 32]);
                    obj.add_signature(ObjectSignature::new(signer.public_key(), signature));
                    let again = SpaceEntry::from_signed(obj).unwrap();
                    if again.encode() != e.encode() {
                        break again;
                    }
                    b = b.wrapping_add(1);
                };
                assert_eq!(again.id(), e.id());
                assert_ne!(again.encode(), e.encode());
                entries.push(again);
                continue;
            }
            // Someone signs an entry's body with a key of their own: its
            // author's other device, or anyone. That is another entry, with
            // another id, judged on its own.
            let author = people.iter().position(|p| p.log.id() == e.author());
            let by = match author {
                Some(a) if rng.chance(50) => a,
                _ => rng.below(PEOPLE),
            };
            let key = &people[by].keys[rng.below(3)];
            if key.public_key() == e.signer() {
                continue;
            }
            let other =
                SpaceEntryBuilder::new(space, e.parents(), e.author(), e.author_head(), e.epoch())
                    .ops(e.ops().to_vec())
                    .sign(key)
                    .unwrap();
            assert_ne!(other.id(), e.id());
            if dag.contains(&other.id()) {
                continue;
            }
            dag.insert(other.id(), other.parents().to_vec(), other.clone());
            entries.push(other);
            continue;
        }
        // who writes, and with which key: its owner, a thief who holds it
        // after it was removed, or a stranger signing as someone else
        let who = match rng.below(100) {
            0..=34 => ANA,
            35..=54 => BEN,
            55..=69 => 2,
            70..=84 => 3,
            _ => EVE,
        };
        let key = if rng.chance(45) { 0 } else { rng.below(3) };
        let forged = rng.chance(4);
        let signer = if forged { EVE } else { who };
        let p = &people[who];
        let order = p.log.dag().log_order();
        let head = if rng.chance(22) {
            order[rng.below(order.len())]
        } else {
            *order.last().unwrap()
        };
        let all: Vec<EntryId> = entries.iter().map(|e| e.id()).collect();
        let parents = match rng.below(100) {
            0..=59 => dag.heads(),
            60..=84 => vec![*rng.pick(&all)],
            _ => vec![*rng.pick(&all), *rng.pick(&all)],
        };
        let someone = |rng: &mut Rng| people[rng.below(PEOPLE)].log.id();
        let mut ops = match rng.below(100) {
            0..=27 => vec![folder()],
            28..=39 => vec![reach(&p.log.id())],
            // another's reach node, or its own by another op than `set`
            40..=42 => vec![reach(&someone(&mut rng))],
            43..=44 => vec![SpaceOp::delete(reach_node_id(&p.log.id()))],
            45..=57 => {
                let role = match rng.below(20) {
                    0..=5 => READER,
                    6..=12 => WRITER,
                    13..=17 => ADMIN,
                    18 => OWNER,
                    _ => 7,
                };
                vec![SpaceOp::add_member(someone(&mut rng), role)]
            }
            58..=67 if step * 2 > steps || rng.chance(30) => {
                vec![some_succeed(&mut rng)]
            }
            58..=71 => vec![SpaceOp::leave()],
            72..=80 => {
                let by: Vec<EntryId> = entries
                    .iter()
                    .filter(|e| e.author() == p.log.id())
                    .map(|e| e.id())
                    .collect();
                let from = if rng.chance(85) && !by.is_empty() {
                    &by
                } else {
                    &all
                };
                let listed: Vec<EntryId> = (0..1 + rng.below(2)).map(|_| *rng.pick(from)).collect();
                let of = p.keys[rng.below(3)].public_key();
                vec![match rng.chance(40) {
                    true => SpaceOp::keep_alone(of, &listed),
                    false => SpaceOp::keep(of, &listed),
                }]
            }
            81..=83 => vec![SpaceOp::start(profile)],
            84..=86 => vec![retired(6)],
            87..=88 => vec![SpaceOp::from_record(Record::new().with(0, 20u32))],
            89..=90 => vec![SpaceOp::from_record(Record::new().with(0, 40u32))],
            91..=92 => vec![SpaceOp::rotate(&[])],
            _ => vec![],
        };
        if rng.chance(20) {
            ops.push(if rng.chance(50) {
                folder()
            } else {
                reach(&p.log.id())
            });
        }
        let e = SpaceEntryBuilder::new(space, &parents, p.log.id(), head, epoch.id())
            .ops(ops)
            .sign(&people[signer].keys[key])
            .unwrap();
        let names = |e: &SpaceEntry| e.ops().iter().any(|o| o.record().uint(0) == Ok(8));
        if names(&e) && !forged && rng.chance(40) {
            // another of their devices names a successor too, before
            // hearing of the first
            let other = SpaceEntryBuilder::new(space, &parents, p.log.id(), head, epoch.id())
                .op(some_succeed(&mut rng))
                .sign(&people[who].keys[rng.below(3)])
                .unwrap();
            if other.id() != e.id() {
                dag.insert(other.id(), other.parents().to_vec(), other.clone());
                entries.push(other);
            }
        }
        dag.insert(e.id(), e.parents().to_vec(), e.clone());
        entries.push(e);
    }
    History {
        people,
        entries,
        epoch,
        enc,
        genesis,
    }
}

impl History {
    fn logs(&self) -> Vec<&IdentityLog> {
        self.people.iter().map(|p| &p.log).collect()
    }

    fn states(&self) -> Vec<Arc<IdentityState>> {
        self.people.iter().map(|p| p.log.state()).collect()
    }

    /// The entries in a random order; the graph holds back the ones whose
    /// parents have not come.
    fn shuffled(&self, rng: &mut Rng) -> Vec<&SpaceEntry> {
        let mut v: Vec<&SpaceEntry> = self.entries.iter().collect();
        for i in (1..v.len()).rev() {
            v.swap(i, rng.below(i + 1));
        }
        v
    }
}

/// Two sets of entries are the same, or the failure says, briefly, which
/// entries are in one only.
fn same(a: &HashSet<EntryId>, b: &HashSet<EntryId>, what: &str) {
    let short = |s: Vec<&EntryId>| -> Vec<String> {
        s.iter()
            .map(|x| format!("{:02x}{:02x}", x[0], x[1]))
            .collect()
    };
    assert!(
        a == b,
        "{what}: only in the first {:?}, only in the second {:?}",
        short(a.difference(b).collect()),
        short(b.difference(a).collect())
    );
}

/// What was made once and is used again. Making a root key, or signing
/// with one, takes half a second or more, and the histories, which start
/// from the same people, need the same ones over and over.
struct Made<K, T>(Mutex<BTreeMap<K, Arc<OnceLock<T>>>>);

impl<K: Ord, T: Clone> Made<K, T> {
    const fn new() -> Self {
        Made(Mutex::new(BTreeMap::new()))
    }

    fn get(&self, key: K, make: impl FnOnce() -> T) -> T {
        let one = self.0.lock().unwrap().entry(key).or_default().clone();
        one.get_or_init(make).clone()
    }
}

/// The root key of a phrase of 32 times the byte `words`.
fn root_of(words: u8) -> Arc<RootKey> {
    static ROOTS: Made<u8, Arc<RootKey>> = Made::new();
    ROOTS.get(words, || {
        Arc::new(RecoveryPhrase::from_entropy(&[words; 32]).root_signing_key())
    })
}

/// The op that gives the identity `id` the root key of the phrase `words`,
/// with that key's own proof.
fn new_root(id: [u8; 32], words: u8) -> IdentityOp {
    static OPS: Made<([u8; 32], u8), IdentityOp> = Made::new();
    OPS.get((id, words), || {
        let key = root_of(words);
        let proof = cardinal_identity::entry::add_key_proof(&*key, &id, Power::Root, None).unwrap();
        let next = RecoveryPhrase::from_entropy(&[words; 32]);
        IdentityOp::add_key(
            key.public_key(),
            cardinal_crypto::Algorithm::Root1,
            Power::Root,
            None,
            Some(proof),
            Some(next.recovery_key_pair().public_key()),
        )
    })
}

/// Goes through `histories`, each a seed and its steps, side by side, and
/// gives what `one` says of each, in their order. A failure in one is the
/// test's.
fn side_by_side<T: Send>(
    histories: &[(u64, usize)],
    one: impl Fn(u64, usize) -> T + Sync,
) -> Vec<T> {
    let next = AtomicUsize::new(0);
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get());
    let mut done: Vec<(usize, T)> = std::thread::scope(|s| {
        let work = || {
            let mut mine = Vec::new();
            loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                let Some((seed, steps)) = histories.get(i) else {
                    return mine;
                };
                mine.push((i, one(*seed, *steps)));
            }
        };
        let all: Vec<_> = (0..threads.min(histories.len()))
            .map(|_| s.spawn(work))
            .collect();
        let ended = all.into_iter().map(|t| t.join());
        ended
            .flat_map(|t| t.unwrap_or_else(|why| std::panic::resume_unwind(why)))
            .collect()
    });
    done.sort_by_key(|(i, _)| *i);
    done.into_iter().map(|(_, t)| t).collect()
}

/// Histories that once failed, by chance, each a seed and its steps. In
/// the last an entry signed again is signed again by its author with the
/// salt it already has (round-1220a): another signed form must still come
/// of it.
const FAILED_ONCE: [(u64, usize); 4] = [
    (17541459634599768894, 30),
    (9386808316164300264, 28),
    (12043217101726890706, 5),
    (14862115766626637178, 25),
];

/// Writes into `log`, of person `n`, a replacement of its first root by
/// the root of the words made from `words`, on `parent`.
fn fork_root(log: &mut IdentityLog, n: usize, words: u8, parent: &EntryId) {
    static ENTRIES: Made<(EntryId, u8), IdentityEntry> = Made::new();
    let id = log.id();
    let e = ENTRIES.get((*parent, words), || {
        let root = root_of(n as u8 + 40);
        EntryBuilder::new(id, &[*parent])
            .op(new_root(id, words))
            .op(IdentityOp::remove_key(root.fingerprint()))
            .sign(&*root)
            .unwrap()
    });
    log.insert(e).unwrap();
}

fn same_validity(a: &Validity, b: &Validity, what: &str) {
    same(&a.author_ok, &b.author_ok, &format!("author_ok, {what}"));
    same(&a.held, &b.held, &format!("held, {what}"));
    same(&a.valid, &b.valid, &format!("valid, {what}"));
    same(
        &a.unwitnessed,
        &b.unwitnessed,
        &format!("unwitnessed, {what}"),
    );
    assert!(a.members == b.members, "members, {what}");
}

/// Everything the native evaluation found against everything the program
/// finds, for what has arrived in `dag`.
fn compare(judge: &Judge, dag: &Dag<SpaceEntry>, logs: &[&IdentityLog], what: &str) {
    let rules = by_rules(dag, logs).unwrap();
    let found = judge.validity();
    same(
        &found.author_ok,
        &rules.author_ok,
        &format!("author_ok, {what}"),
    );
    same(&found.valid, &rules.valid, &format!("valid, {what}"));
    assert!(found.members == rules.members, "members, {what}");
    let closed: HashSet<EntryId> = dag
        .log_order()
        .iter()
        .filter(|x| judge.is_closed(dag, x))
        .copied()
        .collect();
    same(&closed, &rules.closed, &format!("closed, {what}"));
    assert_eq!(
        judge.candidates(dag),
        rules.candidates,
        "candidates, {what}"
    );
    assert_eq!(judge.successor(dag), rules.successor, "successor, {what}");
    // what waits for a witness is what its key signed in good time and
    // does not count; nor does what is held past an author's cut
    assert!(found.unwitnessed.is_disjoint(&found.author_ok), "{what}");
    assert!(found.held.is_disjoint(&found.author_ok), "{what}");
    assert!(found.held.is_disjoint(&found.unwitnessed), "{what}");
}

fn arrive(judge: &mut Judge, dag: &mut Dag<SpaceEntry>, e: &SpaceEntry) {
    match dag.insert(e.id(), e.parents().to_vec(), e.clone()) {
        Inserted::Added(added) => {
            for x in added {
                judge.arrive(dag, &x);
            }
        }
        // the same entry, signed again by its author: judged once
        Inserted::Duplicate | Inserted::Held(_) => {}
    }
}

#[derive(Clone, Copy, Default)]
struct Tally {
    entries: usize,
    valid: usize,
    counted: usize,
    closed: usize,
    succeeded: usize,
    rivals: usize,
    started: usize,
    ownerless: usize,
    members: usize,
    waiting: usize,
    held: usize,
}

impl std::iter::Sum for Tally {
    fn sum<I: Iterator<Item = Tally>>(all: I) -> Tally {
        all.fold(Tally::default(), |a, b| Tally {
            entries: a.entries + b.entries,
            valid: a.valid + b.valid,
            counted: a.counted + b.counted,
            closed: a.closed + b.closed,
            succeeded: a.succeeded + b.succeeded,
            rivals: a.rivals + b.rivals,
            started: a.started + b.started,
            ownerless: a.ownerless + b.ownerless,
            members: a.members + b.members,
            waiting: a.waiting + b.waiting,
            held: a.held + b.held,
        })
    }
}

fn run(seed: u64, steps: usize) -> Tally {
    let mut tally = Tally::default();
    let h = history(seed, steps);
    let logs = h.logs();
    let mut rng = Rng(seed.rotate_left(17) | 1);

    // 1. In the order written, every identity log held from the start.
    let mut dag = Dag::new();
    let mut judge = Judge::new();
    for st in h.states() {
        judge.set_state(&dag, st);
    }
    for e in &h.entries {
        arrive(&mut judge, &mut dag, e);
    }
    compare(&judge, &dag, &logs, &format!("in order (seed {seed})"));
    let found = judge.validity().clone();
    tally.entries += dag.len();
    tally.valid += found.valid.len();
    tally.counted += found.author_ok.len();
    tally.closed += dag.iter().filter(|(x, _)| judge.is_closed(&dag, x)).count();
    tally.succeeded += judge.successor(&dag).is_some() as usize;
    tally.rivals += (judge.candidates(&dag).len() > 1) as usize;
    tally.started += !found.valid.is_empty() as usize;
    tally.ownerless += (!found.valid.is_empty() && judge.owner().is_none()) as usize;
    tally.members += found.members.len();
    tally.waiting += found.unwitnessed.len();
    tally.held += found.held.len();

    // 2. In a random order, compared on the way.
    let mut dag = Dag::new();
    let mut judge = Judge::new();
    for st in h.states() {
        judge.set_state(&dag, st);
    }
    for e in h.shuffled(&mut rng) {
        arrive(&mut judge, &mut dag, e);
        if !dag.is_empty() && rng.chance(8) {
            compare(&judge, &dag, &logs, &format!("on the way (seed {seed})"));
        }
    }
    compare(&judge, &dag, &logs, &format!("shuffled (seed {seed})"));
    same_validity(judge.validity(), &found, &format!("shuffled (seed {seed})"));

    // 3. In a random order, while identity logs arrive late, and as they
    // were at some earlier time before they are as they are now.
    let mut dag = Dag::new();
    let mut judge = Judge::new();
    for p in &h.people {
        if rng.chance(50) {
            judge.set_state(&dag, rng.pick(&p.was).clone());
        }
    }
    for e in h.shuffled(&mut rng) {
        arrive(&mut judge, &mut dag, e);
        if rng.chance(12) {
            let p = rng.pick(&h.people);
            judge.set_state(&dag, rng.pick(&p.was).clone());
        }
    }
    for st in h.states() {
        judge.set_state(&dag, st);
    }
    compare(&judge, &dag, &logs, &format!("late logs (seed {seed})"));
    same_validity(
        judge.validity(),
        &found,
        &format!("late logs (seed {seed})"),
    );
    tally
}

#[test]
fn native_matches_rules_fixed_seeds() {
    let histories: Vec<(u64, usize)> = (1..=120)
        .map(|seed| (seed, 12 + (seed as usize * 7) % 30))
        .collect();
    let t: Tally = side_by_side(&histories, run).into_iter().sum();
    eprintln!(
        "{} entries: {} valid, {} with a signature that counts, {} closed, {} waiting for a \
         witness, {} held past a cut; {} spaces started, {} with no owner, {} succeeded, {} \
         with a rival; {} members",
        t.entries,
        t.valid,
        t.counted,
        t.closed,
        t.waiting,
        t.held,
        t.started,
        t.ownerless,
        t.succeeded,
        t.rivals,
        t.members
    );
    // the histories reach what the rules are about
    assert!(t.valid * 6 > t.entries && t.valid < t.counted, "valid");
    assert!(t.counted < t.entries, "signatures that do not count");
    assert!(t.closed > 20 && t.succeeded > 10, "successions");
    assert!(t.rivals > 0, "two successors named, of which one stands");
    assert!(t.waiting > 10, "entries waiting for a witness");
    assert!(t.held > 10, "entries held past a frozen author's cut");
    assert!(t.ownerless > 10 && t.started > 80, "kinds of space");
}

#[test]
fn native_matches_rules_where_it_once_did_not() {
    side_by_side(&FAILED_ONCE, run);
}

/// `n` histories of any seed.
fn histories(n: usize, steps: std::ops::Range<usize>) -> impl Strategy<Value = Vec<(u64, usize)>> {
    proptest::collection::vec((any::<u64>(), steps), n)
}

proptest! {
    // 48 histories, 24 at a time side by side
    #![proptest_config(ProptestConfig::with_cases(2))]
    #[test]
    fn native_matches_rules(all in histories(24, 5..45)) {
        side_by_side(&all, run);
    }
}

/// The valid heads, by their definition: each valid entry that no other
/// valid entry descends from.
fn valid_heads(space: &Space) -> Vec<EntryId> {
    let valid = &space.validity().valid;
    let mut heads: Vec<EntryId> = valid
        .iter()
        .filter(|x| space.dag().descendants(x).is_disjoint(valid))
        .copied()
        .collect();
    heads.sort();
    heads
}

/// The current epoch, by its definition.
fn current_epoch(space: &Space) -> Option<EntryId> {
    let dag = space.dag();
    let starts =
        |x: &&EntryId| space.validity().is_valid(x) && dag.get(x).is_some_and(|e| e.starts_epoch());
    let starters: Vec<&EntryId> = dag.log_order().iter().filter(starts).collect();
    let open = |s: &&&EntryId| !starters.iter().any(|t| dag.is_ancestor(s, t));
    starters.iter().rfind(open).map(|s| **s)
}

fn check_space(space: &Space, logs: &[&IdentityLog], what: &str) {
    compare(space.judge(), space.dag(), logs, what);
    let again = State::compute(space.profile(), space.dag(), &space.validity().valid);
    assert!(
        space.state().canonical() == again.canonical(),
        "state, {what}"
    );
    assert!(space.heads() == valid_heads(space), "valid heads, {what}");
    let started = space.epoch_started_by().map(|(entry, _)| entry);
    assert_eq!(started, current_epoch(space), "epoch, {what}");
}

fn run_space(seed: u64, steps: usize) -> (u64, u64) {
    let h = history(seed, steps);
    let logs = h.logs();
    let mut rng = Rng(seed.rotate_left(29) | 1);
    let sealed: Vec<SealedEntry> = h.entries[1..]
        .iter()
        .map(|e| SealedEntry::seal(e, &h.epoch, None).unwrap())
        .collect();
    // Identity logs come late and change, as they do on a device.
    let ana = rng.chance(60).then(|| h.people[ANA].log.state());
    let Ok(mut space) = Space::open_genesis(&h.genesis, &[h.enc], ana) else {
        // a genesis with no `start` op is not a space to open
        assert!(h.entries[0].profile().is_none());
        return (0, 0);
    };
    let mut order: Vec<&SealedEntry> = sealed.iter().collect();
    for i in (1..order.len()).rev() {
        order.swap(i, rng.below(i + 1));
    }
    // An entry whose key the logs held do not list yet is not stored, and
    // is offered again once they change (D207).
    let mut refused: Vec<SealedEntry> = Vec::new();
    let again = |space: &mut Space, refused: &mut Vec<SealedEntry>| {
        for s in std::mem::take(refused) {
            match space.receive(s.clone(), &[h.enc]) {
                Err(cardinal_space::Error::KeyNotListed(_)) => refused.push(s),
                r => {
                    r.unwrap();
                }
            }
        }
    };
    for s in order {
        match space.receive(s.clone(), &[h.enc]) {
            Err(cardinal_space::Error::KeyNotListed(_)) => refused.push(s.clone()),
            r => {
                r.unwrap();
            }
        }
        match rng.below(100) {
            0..=9 => {
                let p = rng.pick(&h.people);
                space.set_identity(rng.pick(&p.was).clone());
                again(&mut space, &mut refused);
            }
            10..=14 => {
                space.set_identities(h.states());
                again(&mut space, &mut refused);
            }
            _ => {}
        }
        if rng.chance(6) {
            // whatever logs are held now, what is kept adds up
            let again = State::compute(space.profile(), space.dag(), &space.validity().valid);
            assert!(
                space.state().canonical() == again.canonical(),
                "seed {seed}"
            );
            assert!(
                space.heads() == valid_heads(&space),
                "on the way (seed {seed})"
            );
        }
    }
    space.set_identities(h.states());
    again(&mut space, &mut refused);
    check_space(&space, &logs, &format!("space (seed {seed})"));
    // Every sealed form it was given is kept, so that sets reconcile, and
    // an entry signed twice by its author is one entry.
    // (what no log held lists at all is never stored)
    let never: HashSet<[u8; 32]> = refused.iter().map(|s| s.sealed_id()).collect();
    let forms: HashSet<[u8; 32]> = sealed
        .iter()
        .map(|s| s.sealed_id())
        .filter(|s| !never.contains(s))
        .collect();
    let kept: HashSet<[u8; 32]> = space.sealed_entries().map(|(_, s)| s.sealed_id()).collect();
    assert!(
        forms.is_subset(&kept),
        "a sealed form was dropped (seed {seed})"
    );
    let ids: HashSet<EntryId> = h.entries.iter().map(|e| e.id()).collect();
    if never.is_empty() {
        assert_eq!(space.dag().len() + space.dag().held().count(), ids.len());
    }

    // A device that writes here builds on what it holds valid, and what it
    // writes is judged like anything else.
    let heads = space.heads();
    let ben = &h.people[BEN];
    let wrote = space.write_entry(&ben.log, &ben.keys[0], vec![folder()], None);
    match wrote {
        Ok((id, _)) => {
            let e = space.entry(&id).unwrap();
            assert_eq!(e.parents(), heads.as_slice(), "parents (seed {seed})");
            assert!(!space.ended());
            check_space(&space, &logs, &format!("after a write (seed {seed})"));
        }
        // nothing valid to build on, or the space has ended
        Err(_) => assert!(heads.is_empty() || space.ended(), "seed {seed}"),
    }
    let stats = space.stats();
    (stats.appended, stats.recomputed)
}

#[test]
fn a_space_keeps_what_it_holds_up_to_date() {
    let histories: Vec<(u64, usize)> = (1..=60)
        .map(|seed| (seed, 10 + (seed as usize * 5) % 30))
        .collect();
    let (mut appended, mut recomputed) = (0, 0);
    for (a, r) in side_by_side(&histories, run_space) {
        appended += a;
        recomputed += r;
    }
    eprintln!("{appended} entries appended, {recomputed} recomputations");
    assert!(appended > 0 && recomputed > 0);
}

#[test]
fn a_space_keeps_up_where_it_once_did_not() {
    side_by_side(&FAILED_ONCE, run_space);
}

proptest! {
    // 24 histories side by side
    #![proptest_config(ProptestConfig::with_cases(1))]
    #[test]
    fn a_space_keeps_up(all in histories(24, 5..40)) {
        side_by_side(&all, run_space);
    }
}

// ------------------------------------------------------------- scenarios
//
// The space scenarios of the specification's `model/scenarios.py`, with real
// entries and real identity logs: each says what the rules must give, and
// each is also compared with the program. Keys are named as there: `a` is a
// person's admin key and `p` their phone, a device key.

const A: usize = 0; // the admin key
const P: usize = 1; // the phone
const CY: usize = 2;

struct Scene {
    people: Vec<Person>,
    dag: Dag<SpaceEntry>,
    judge: Judge,
    named: std::collections::HashMap<&'static str, EntryId>,
    space: EntryId,
}

impl Scene {
    /// A space whose genesis `author` writes with `key`, naming `members`.
    fn new(
        author: usize,
        key: usize,
        members: &[(usize, u64)],
        succeeds: Option<[u8; 32]>,
    ) -> Scene {
        let people = people();
        // fields 3, 4, 6 and 8 all, or none (D168)
        let from = cardinal_space::entry::Succession {
            succeeds,
            initial_state: succeeds.map(|_| Record::new().with(1, vec![9u8; 32])),
            ..Default::default()
        };
        let mut ops = vec![SpaceOp::start_with(
            group::GROUP,
            cardinal_space::entry::draft_protocol(),
            &from,
        )];
        ops.extend(
            members
                .iter()
                .map(|(m, r)| SpaceOp::add_member(people[*m].log.id(), *r)),
        );
        let head = *people[author].log.dag().log_order().last().unwrap();
        let g = SpaceEntryBuilder::genesis(people[author].log.id(), head, [1; 16])
            .ops(ops)
            .sign(&people[author].keys[key])
            .unwrap();
        let mut scene = Scene {
            people,
            dag: Dag::new(),
            judge: Judge::new(),
            named: Default::default(),
            space: g.id(),
        };
        for p in &scene.people {
            scene.judge.set_state(&scene.dag, p.log.state());
        }
        scene.named.insert("genesis", g.id());
        arrive(&mut scene.judge, &mut scene.dag, &g);
        scene
    }

    fn id(&self, who: usize) -> [u8; 32] {
        self.people[who].log.id()
    }

    /// Writes an entry: on the heads of everything, or on `parents`.
    fn write(
        &mut self,
        name: &'static str,
        who: usize,
        key: usize,
        ops: Vec<SpaceOp>,
        parents: Option<&[&str]>,
    ) {
        let head = *self.people[who].log.dag().log_order().last().unwrap();
        self.write_on(name, who, key, ops, parents, head);
    }

    /// Writes an entry on the heads of everything that cites `head` of
    /// its author's log.
    fn write_citing(
        &mut self,
        name: &'static str,
        who: usize,
        key: usize,
        ops: Vec<SpaceOp>,
        head: EntryId,
    ) {
        self.write_on(name, who, key, ops, None, head);
    }

    fn write_on(
        &mut self,
        name: &'static str,
        who: usize,
        key: usize,
        ops: Vec<SpaceOp>,
        parents: Option<&[&str]>,
        head: EntryId,
    ) {
        let parents: Vec<EntryId> = match parents {
            Some(names) => names.iter().map(|n| self.named[n]).collect(),
            None => self.dag.heads(),
        };
        let p = &self.people[who];
        // the time tells apart two entries that say the same thing in the
        // same place: without it they would be one entry, signed twice
        let e = SpaceEntryBuilder::new(self.space, &parents, p.log.id(), head, [1; 16])
            .ops(ops)
            .time(self.named.len() as u64)
            .sign(&p.keys[key])
            .unwrap();
        self.named.insert(name, e.id());
        arrive(&mut self.judge, &mut self.dag, &e);
    }

    /// Removes a person's phone from their identity.
    fn remove_phone(&mut self, who: usize) {
        let p = &mut self.people[who];
        let key = p.ids[P].fingerprint();
        p.log.remove_key(&p.ids[A], &key).unwrap();
        self.judge.set_state(&self.dag, p.log.state());
    }

    fn valid(&self, names: &[&str]) -> Vec<bool> {
        let logs: Vec<&IdentityLog> = self.people.iter().map(|p| &p.log).collect();
        compare(&self.judge, &self.dag, &logs, "scenario");
        let valid = &self.judge.validity().valid;
        names
            .iter()
            .map(|n| valid.contains(&self.named[n]))
            .collect()
    }

    fn all_valid(&self, names: &[&str]) -> bool {
        self.valid(names).iter().all(|v| *v)
    }

    fn none_valid(&self, names: &[&str]) -> bool {
        !self.valid(names).iter().any(|v| *v)
    }

    fn is_member(&self, who: usize, role: u64) -> bool {
        let m = cardinal_space::Member {
            identity: self.id(who),
            role,
        };
        self.judge.validity().members.contains(&m)
    }

    fn successor(&self) -> Option<[u8; 32]> {
        self.judge.successor(&self.dag)
    }
}

fn add(s: &Scene, who: usize, role: u64) -> Vec<SpaceOp> {
    vec![SpaceOp::add_member(s.id(who), role)]
}

fn app() -> Vec<SpaceOp> {
    vec![folder()]
}

/// A `succeed` that hands the space on to `to` (field 5, D334).
fn hand_on(n: u8, to: [u8; 32]) -> Vec<SpaceOp> {
    vec![SpaceOp::hand_on_naming([n; 32], &[], [0; 32], Some(to))]
}

fn succeed(n: u8) -> Vec<SpaceOp> {
    vec![SpaceOp::succeed_naming([n; 32], &[], [0; 32])]
}

fn keep(s: &Scene, who: usize, key: usize, listed: &[&str]) -> Vec<SpaceOp> {
    let listed: Vec<EntryId> = listed.iter().map(|n| s.named[n]).collect();
    vec![SpaceOp::keep(s.people[who].keys[key].public_key(), &listed)]
}

fn keep_alone(s: &Scene, who: usize, key: usize, listed: &[&str]) -> Vec<SpaceOp> {
    let listed: Vec<EntryId> = listed.iter().map(|n| s.named[n]).collect();
    vec![SpaceOp::keep_alone(
        s.people[who].keys[key].public_key(),
        &listed,
    )]
}

/// D338, the model's scenario of the same name: her phone, which started
/// the group, is lost, and what others rest on in it is kept alone. The
/// group goes on for them, and what she said waits for her review.
#[test]
fn a_group_outlives_the_phone_that_started_it() {
    const MAL: usize = 3;
    let mut s = Scene::new(ANA, P, &[(ANA, OWNER)], None);
    s.write("a1", ANA, P, app(), None);
    s.write("addB", ANA, P, add(&s, BEN, ADMIN), None);
    s.write("addC", ANA, P, add(&s, CY, WRITER), None);
    s.write("b1", BEN, P, app(), None);
    s.write("c1", CY, P, app(), None);
    s.write("a2", ANA, P, app(), None);
    let before = *s.people[ANA].log.dag().log_order().last().unwrap();
    s.remove_phone(ANA);
    assert!(s.none_valid(&["genesis", "a1", "addB", "addC", "b1", "c1", "a2"]));
    let listed = keep_alone(&s, ANA, P, &["genesis", "addB", "addC"]);
    s.write("k", ANA, A, listed, None);
    assert!(s.all_valid(&["genesis", "addB", "addC", "b1", "c1", "k"]));
    assert!(s.none_valid(&["a1", "a2"]));
    assert!(s.is_member(BEN, ADMIN) && s.is_member(CY, WRITER));
    // what she said is still there to be reviewed
    let waits: Vec<EntryId> = s.judge.validity().unwitnessed.iter().copied().collect();
    assert!(waits.contains(&s.named["a1"]) && waits.contains(&s.named["a2"]));
    assert_eq!(waits.len(), 2);
    // whoever has the phone adds someone now, with old parents: not
    // listed, so it does not count, nor what they write
    let mal = add(&s, MAL, ADMIN);
    s.write_on("late", ANA, P, mal, Some(&["a1"]), before);
    s.write("m1", MAL, P, app(), Some(&["late"]));
    assert!(s.none_valid(&["late", "m1"]) && !s.is_member(MAL, ADMIN));
    // her review keeps the rest
    s.write("k2", ANA, A, keep(&s, ANA, P, &["a2"]), None);
    assert!(s.all_valid(&["a1", "a2"]) && s.none_valid(&["late", "m1"]));
}

/// D338: the same addition, kept alone and kept as any `keep` does. Only
/// the second vouches for what the phone wrote before it.
#[test]
fn keeping_an_addition_alone_keeps_nothing_before_it() {
    for alone in [true, false] {
        let mut s = Scene::new(ANA, A, &[(ANA, OWNER)], None);
        s.write("thief", ANA, P, app(), None);
        s.write("add", ANA, P, add(&s, BEN, WRITER), None);
        let of = |s: &Scene| match alone {
            true => keep_alone(s, ANA, P, &["add"]),
            false => keep(s, ANA, P, &["add"]),
        };
        // its own `keep` keeps nothing, whichever it is
        s.write("self", ANA, P, of(&s), None);
        s.remove_phone(ANA);
        assert!(s.none_valid(&["thief", "add", "self"]));
        s.write("k", ANA, A, of(&s), None);
        assert_eq!(s.valid(&["add", "thief"]), [true, !alone]);
    }
}

/// D338: a `keep` of one entry alone, before the phone is removed, leaves
/// what came before it still to be kept.
#[test]
fn a_keep_alone_covers_only_what_it_lists() {
    let mut s = Scene::new(ANA, A, &[(ANA, OWNER)], None);
    s.write("p1", ANA, P, app(), None);
    s.write("p2", ANA, P, add(&s, BEN, WRITER), None);
    let phone = s.people[ANA].ids[P].fingerprint();
    let waits = |s: &Scene, n: &str| s.judge.not_yet_witnessed(&s.dag, &s.named[n]);
    let alone = keep_alone(&s, ANA, P, &["p2"]);
    s.write("k1", ANA, A, alone, Some(&["genesis"]));
    assert!(waits(&s, "p1") && !waits(&s, "p2"));
    assert!(s.judge.unwitnessed_work(&s.dag, &phone));
    let first = keep_alone(&s, ANA, P, &["p1"]);
    s.write("k2", ANA, A, first, Some(&["genesis"]));
    assert!(!waits(&s, "p1") && !s.judge.unwitnessed_work(&s.dag, &phone));
    s.remove_phone(ANA);
    assert!(s.all_valid(&["p1", "p2"]));
}

#[test]
fn witnessing_does_not_loop_through_members() {
    let mut s = Scene::new(ANA, A, &[(ANA, OWNER)], None);
    s.write("x", ANA, P, add(&s, BEN, WRITER), None);
    s.write("w", ANA, A, app(), None);
    s.write("ben", BEN, P, app(), None);
    // her phone is removed by an entry the witness does not cite. (From
    // her log's heads: a removal from before the phone listed its space
    // key would void the listing, and every entry the phone signed with
    // it, witnessed or not; see the report of round-1212d.)
    let ana = &mut s.people[ANA];
    let (log, phone) = (ana.log.id(), ana.ids[P].fingerprint());
    let lost = EntryBuilder::new(log, &ana.log.heads())
        .op(IdentityOp::remove_key(phone))
        .sign(&ana.ids[A])
        .unwrap();
    ana.log.insert(lost).unwrap();
    s.judge.set_state(&s.dag, s.people[ANA].log.state());
    assert!(s.all_valid(&["x", "w", "ben"]) && s.is_member(BEN, WRITER));
}

#[test]
fn roles_are_only_given() {
    // adding someone again takes nothing away: there is no lowering, and an
    // admin's additions stand whatever is written beside them or after
    let mut s = Scene::new(ANA, A, &[(ANA, OWNER)], None);
    s.write("e1", ANA, A, add(&s, BEN, ADMIN), None);
    s.write("again", ANA, A, add(&s, BEN, READER), None);
    s.write("add", BEN, P, add(&s, CY, WRITER), None);
    s.write("cy", CY, P, app(), None);
    s.write("old", BEN, P, add(&s, CY, ADMIN), Some(&["e1"]));
    assert!(s.all_valid(&["add", "cy", "old"]));
    assert!(s.is_member(BEN, ADMIN) && s.is_member(BEN, READER));
    assert!(s.is_member(CY, WRITER) && s.is_member(CY, ADMIN));
    assert_eq!(s.judge.validity().role_of(&s.id(BEN)), Some(ADMIN));
}

#[test]
fn a_role_counts_from_the_entry_that_gave_it() {
    let mut s = Scene::new(ANA, A, &[(ANA, OWNER)], None);
    s.write("e1", ANA, A, add(&s, BEN, READER), None);
    s.write("e2", ANA, A, add(&s, BEN, WRITER), None);
    s.write("early", BEN, P, app(), Some(&["e1"])); // still a reader there
    s.write("late", BEN, P, app(), Some(&["e2"]));
    assert_eq!(s.valid(&["early", "late"]), [false, true]);
}

#[test]
fn a_reader_writes_its_own_reach_node_and_nothing_else() {
    let mut s = Scene::new(ANA, A, &[(ANA, OWNER), (BEN, READER), (CY, READER)], None);
    let ben = s.id(BEN);
    let node = reach_node_id(&ben);
    // it is his from the start: nothing makes it first
    s.write("reach", BEN, P, vec![reach(&ben)], Some(&["genesis"]));
    s.write("message", BEN, P, app(), None);
    s.write("moved", BEN, A, vec![reach(&ben)], None);
    // any field of it, and nothing else in the same entry
    let other = vec![SpaceOp::set(node, 7, Some(Value::from(1u64)))];
    s.write("other field", BEN, P, other, None);
    let mut both = vec![reach(&ben)];
    both.extend(app());
    s.write("beside", BEN, P, both, None);
    // not someone else's, and only with `set`
    s.write("theirs", CY, P, vec![reach(&ben)], None);
    s.write("deleted", BEN, P, vec![SpaceOp::delete(node)], None);
    s.write("empty", CY, P, vec![], None);
    // A `set` whose field 1 is not an id is no `set` of his reach node, or
    // of anything: it is an application op like any other numbered 32 or
    // above, and a reader's is invalid. A writer's is valid, and what it
    // does is for state to say (`state.md#a-node-made-in-the-same-entry`).
    let on = |node: Value| {
        let r = Record::new().with(0, 33u32).with(1, node);
        vec![SpaceOp::from_record(r.with(2, 1u32).with(3, "there"))]
    };
    s.write("reader int", BEN, P, on(Value::from(0u32)), None);
    s.write(
        "reader short",
        BEN,
        P,
        on(Value::from(node[..15].to_vec())),
        None,
    );
    s.write("owner int", ANA, A, on(Value::from(0u32)), None);
    assert_eq!(
        s.valid(&["reader int", "reader short", "owner int"]),
        [false, false, true]
    );
    // leaving, which empties it in the same entry
    let cy = s.id(CY);
    let gone = cardinal_space::relationship::leave_ops(&cy);
    assert_eq!(gone.len(), 2);
    s.write("gone", CY, P, gone, None);
    assert_eq!(
        s.valid(&[
            "reach",
            "message",
            "moved",
            "other field",
            "beside",
            "theirs",
            "deleted",
            "empty",
            "gone"
        ]),
        [true, false, true, true, false, false, false, true, true]
    );
    assert!(s.judge.has_left(&s.dag, &cy));
}

#[test]
fn leaving_is_a_statement() {
    let mut s = Scene::new(ANA, A, &[(ANA, OWNER)], None);
    s.write("e1", ANA, A, add(&s, CY, WRITER), None);
    assert!(!s.judge.has_left(&s.dag, &s.id(CY)));
    s.write("bye", CY, P, vec![SpaceOp::leave()], None);
    s.write("back", CY, P, app(), None);
    s.write("old", CY, P, app(), Some(&["e1"]));
    // it changes nothing about what is valid
    assert!(s.all_valid(&["bye", "back", "old"]) && s.is_member(CY, WRITER));
    assert!(s.judge.has_left(&s.dag, &s.id(CY)));
    assert!(!s.judge.has_left(&s.dag, &s.id(ANA)));
    // one who is added again is back, if the addition had seen them leave
    s.write("beside", ANA, A, add(&s, CY, WRITER), Some(&["e1"]));
    assert!(s.judge.has_left(&s.dag, &s.id(CY)));
    s.write("again", ANA, A, add(&s, CY, READER), None);
    assert!(!s.judge.has_left(&s.dag, &s.id(CY)));
    // a stranger's leave is nobody's
    s.write("eve", EVE, A, vec![SpaceOp::leave()], None);
    assert!(s.none_valid(&["eve"]) && !s.judge.has_left(&s.dag, &s.id(EVE)));
}

/// `spaces.md#holding-a-space`: a member accepts a space by writing any
/// valid entry in it. One who left has taken that back: added again, they
/// accept by an entry that descends from that addition.
#[test]
fn acceptance_is_taken_back_by_leaving() {
    let mut s = Scene::new(ANA, A, &[(ANA, OWNER)], None);
    let cy = s.id(CY);
    // whoever wrote the genesis accepted it there
    assert!(s.judge.accepted(&s.dag, &s.id(ANA)));
    s.write("e1", ANA, A, add(&s, CY, WRITER), None);
    assert!(!s.judge.accepted(&s.dag, &cy), "being added is an offer");
    s.write("hello", CY, P, app(), None);
    assert!(s.judge.accepted(&s.dag, &cy));
    s.write("bye", CY, P, vec![SpaceOp::leave()], None);
    assert!(!s.judge.accepted(&s.dag, &cy));
    // what another of their devices wrote without having seen the leave is
    // no answer to an offer that had not been made yet
    s.write("meanwhile", CY, A, app(), Some(&["hello"]));
    assert!(!s.judge.accepted(&s.dag, &cy));
    s.write("again", ANA, A, add(&s, CY, WRITER), Some(&["bye"]));
    assert!(!s.judge.has_left(&s.dag, &cy));
    assert!(
        !s.judge.accepted(&s.dag, &cy),
        "added again is offered again"
    );
    s.write("beside", CY, A, app(), Some(&["bye", "meanwhile"]));
    assert!(
        !s.judge.accepted(&s.dag, &cy),
        "it had not seen the addition"
    );
    s.write("back", CY, P, app(), Some(&["again"]));
    assert!(s.all_valid(&["hello", "meanwhile", "beside", "back"]));
    assert!(s.judge.accepted(&s.dag, &cy));
    // leaving again takes it back again, and each leave needs its answer
    s.write("bye2", CY, P, vec![SpaceOp::leave()], None);
    assert!(!s.judge.accepted(&s.dag, &cy));
    s.write("again2", ANA, A, add(&s, CY, READER), None);
    assert!(!s.judge.accepted(&s.dag, &cy));
    s.write("back2", CY, P, vec![reach(&cy)], None);
    assert!(s.judge.accepted(&s.dag, &cy));
    // an entry that does not count accepts nothing
    s.write("e2", ANA, A, add(&s, BEN, READER), None);
    s.write("no", BEN, P, app(), None);
    assert!(s.none_valid(&["no"]) && !s.judge.accepted(&s.dag, &s.id(BEN)));
}

/// `spaces.md#authors`: before a key is removed, an entry of it is not yet
/// witnessed if it would not be witnessed were the key removed now: no
/// entry of the same author under another key descends from it, and no
/// `keep` covers it.
#[test]
fn not_yet_witnessed() {
    let mut s = Scene::new(ANA, A, &[(ANA, OWNER)], None);
    let phone = s.people[ANA].ids[P].fingerprint();
    let laptop = s.people[ANA].ids[A].fingerprint();
    assert!(!s.judge.unwitnessed_work(&s.dag, &phone));
    s.write("p1", ANA, P, app(), None);
    s.write("p2", ANA, P, app(), None);
    assert!(s.judge.unwitnessed_work(&s.dag, &phone));
    // the genesis is the laptop's, and the phone built on it
    assert!(!s.judge.unwitnessed_work(&s.dag, &laptop));
    // someone else building on it witnesses nothing
    s.write("e1", ANA, A, add(&s, BEN, WRITER), Some(&["genesis"]));
    s.write("b1", BEN, P, app(), Some(&["p2", "e1"]));
    assert!(s.judge.unwitnessed_work(&s.dag, &phone));
    // a `keep` for another key covers nothing of this one's
    s.write("other", ANA, A, keep(&s, ANA, A, &["p2"]), Some(&["e1"]));
    assert!(s.judge.unwitnessed_work(&s.dag, &phone));
    // a `keep` that lists an entry covers what came before it, and not
    // what came after
    s.write("k1", ANA, A, keep(&s, ANA, P, &["p1"]), Some(&["e1"]));
    assert!(s.judge.unwitnessed_work(&s.dag, &phone));
    s.write("k2", ANA, A, keep(&s, ANA, P, &["p2"]), Some(&["e1"]));
    assert!(!s.judge.unwitnessed_work(&s.dag, &phone));
    // and so it is when the key is removed: nothing of the phone's is lost
    s.remove_phone(ANA);
    assert!(s.all_valid(&["p1", "p2"]));
    assert!(s.judge.validity().unwitnessed.is_empty());
}

#[test]
fn succession_closes_the_old_space() {
    let mut s = Scene::new(ANA, A, &[(ANA, OWNER)], None);
    s.write("e1", ANA, A, add(&s, BEN, ADMIN), None);
    s.write("inflight", BEN, P, app(), Some(&["e1"]));
    s.write("succ", ANA, A, succeed(7), Some(&["e1"]));
    s.write("after", BEN, P, app(), Some(&["succ", "inflight"]));
    s.write("addafter", BEN, P, add(&s, BEN, ADMIN), Some(&["succ"]));
    assert!(s.all_valid(&["succ", "inflight"]) && s.none_valid(&["after", "addafter"]));
    assert_eq!(s.successor(), Some([7; 32]));
    assert!(s.judge.closes(&s.dag, &[s.named["succ"]]));
    assert!(!s.judge.closes(&s.dag, &[s.named["inflight"]]));
}

#[test]
fn only_the_owner_ends_a_space() {
    let mut s = Scene::new(ANA, A, &[(ANA, OWNER)], None);
    s.write("e1", ANA, A, add(&s, BEN, ADMIN), None);
    s.write("coup", BEN, P, succeed(2), None);
    s.write("crown", BEN, P, add(&s, BEN, OWNER), Some(&["e1"]));
    s.write("eve", EVE, P, succeed(3), Some(&["genesis"]));
    s.write("work", ANA, A, app(), None);
    assert!(s.none_valid(&["coup", "crown", "eve"]) && s.all_valid(&["work"]));
    assert_eq!(s.successor(), None);
    assert_eq!(s.judge.owner(), Some(s.id(ANA)));
    assert!(!s.is_member(BEN, OWNER));
}

#[test]
fn of_two_successors_the_smallest_id_stands() {
    // two of the owner's devices each succeed before hearing of the other
    let mut s = Scene::new(ANA, A, &[(ANA, OWNER)], None);
    s.write("e1", ANA, A, add(&s, BEN, WRITER), None);
    s.write("s2", ANA, A, succeed(2), Some(&["e1"]));
    s.write("s1", ANA, P, succeed(1), Some(&["e1"]));
    s.write("x", BEN, P, app(), Some(&["s2"]));
    assert!(s.all_valid(&["s1", "s2"]) && s.none_valid(&["x"]));
    assert_eq!(s.successor(), Some([1; 32]));
    // a succeed that descends from one is invalid like any entry there, and
    // names nothing, however small the id it names
    s.write("s0", ANA, A, succeed(0), Some(&["s1"]));
    assert!(s.none_valid(&["s0"]));
    assert_eq!(s.successor(), Some([1; 32]));
}

#[test]
fn a_stolen_phone_s_succession_stands_or_falls_with_its_key() {
    let mut s = Scene::new(ANA, A, &[(ANA, OWNER)], None);
    s.write("e1", ANA, A, add(&s, BEN, WRITER), None);
    s.write("b1", BEN, P, app(), None);
    // a thief holding Ana's phone succeeds the space, from an old point
    s.write("t", ANA, P, succeed(7), Some(&["e1"]));
    s.write("b2", BEN, P, app(), Some(&["t", "b1"]));
    assert_eq!(s.valid(&["b1", "b2"]), [true, false]);
    assert_eq!(s.successor(), Some([7; 32]));
    // Ana removes the phone. The succeed is void, the space is open again,
    // and nothing honest was lost
    s.remove_phone(ANA);
    assert_eq!(s.valid(&["t", "e1", "b1", "b2"]), [false, true, true, true]);
    assert_eq!(s.successor(), None);
    // or she keeps it, and puts things right in the successor. A keep counts
    // by its signature alone, so it works in the space it closes
    s.write("k", ANA, A, keep(&s, ANA, P, &["t"]), Some(&["t"]));
    assert_eq!(s.valid(&["t", "b2", "k"]), [true, false, false]);
    assert_eq!(s.successor(), Some([7; 32]));
}

/// D334, the model's `a_group_change_survives_the_phone_that_made_it`: her
/// laptop wrote one empty entry on the phone's `succeed` and one in the
/// successor, so the change, and what the members wrote since, stand once
/// the phone is removed. Without them they wait, and a `keep` in each
/// brings them back.
#[test]
fn a_group_change_survives_the_phone_that_made_it() {
    let mut s = Scene::new(ANA, P, &[(ANA, OWNER)], None);
    s.write("w", ANA, A, add(&s, BEN, WRITER), None);
    s.write("s", ANA, P, succeed(7), None);
    let made = s.named["s"];
    assert!(s.judge.not_yet_witnessed(&s.dag, &made));
    // someone else, and the phone itself, vouch for nothing
    s.write("b", BEN, P, app(), Some(&["s"]));
    s.write("self", ANA, P, vec![], Some(&["s"]));
    assert!(s.judge.not_yet_witnessed(&s.dag, &made));
    s.write("ack", ANA, A, vec![], Some(&["s"]));
    assert!(!s.judge.not_yet_witnessed(&s.dag, &made));
    let mut t = Scene::new(ANA, P, &[(ANA, OWNER), (BEN, WRITER)], Some([9; 32]));
    t.write("tb", BEN, P, app(), None);
    assert!(t.judge.not_yet_witnessed(&t.dag, &t.named["genesis"]));
    t.write("tw", ANA, A, vec![], None);
    assert!(!t.judge.not_yet_witnessed(&t.dag, &t.named["genesis"]));
    s.remove_phone(ANA);
    t.remove_phone(ANA);
    assert!(s.all_valid(&["genesis", "w", "s"]) && s.none_valid(&["ack"]));
    assert_eq!(s.successor(), Some([7; 32]));
    assert!(t.all_valid(&["genesis", "tb", "tw"]));
    // nothing of hers built on them: they wait, and one keep in each does it
    let mut s = Scene::new(ANA, A, &[(ANA, OWNER), (BEN, WRITER)], None);
    s.write("s", ANA, P, succeed(7), None);
    let mut t = Scene::new(ANA, P, &[(ANA, OWNER), (BEN, WRITER)], Some([9; 32]));
    t.write("tb", BEN, P, app(), None);
    s.remove_phone(ANA);
    t.remove_phone(ANA);
    assert_eq!(s.successor(), None);
    assert!(t.none_valid(&["genesis", "tb"]) && t.judge.validity().members.is_empty());
    s.write("k", ANA, A, keep(&s, ANA, P, &["s"]), Some(&["s"]));
    t.write("k", ANA, A, keep(&t, ANA, P, &["genesis"]), None);
    assert_eq!(s.successor(), Some([7; 32]));
    assert!(t.all_valid(&["genesis", "tb", "k"]));
}

/// A witness written after its author's device had learned of the removal
/// vouches for nothing (`spaces.md#authors`): the change still waits.
#[test]
fn a_witness_that_knows_of_the_removal_saves_no_succession() {
    let mut s = Scene::new(ANA, A, &[(ANA, OWNER)], None);
    s.write("s", ANA, P, succeed(7), None);
    s.remove_phone(ANA);
    s.write("late", ANA, A, vec![], Some(&["s"]));
    assert!(s.none_valid(&["s"]));
    assert_eq!(s.successor(), None);
}

/// D334, the model's `a_hand_on_is_kept_never_witnessed`: a `succeed` that
/// names a new owner falls with the phone, whatever was built on it, and a
/// `keep` for it, before the loss or after, makes it stand.
#[test]
fn a_hand_on_is_kept_never_witnessed() {
    for before in [false, true] {
        let members = [(ANA, OWNER), (BEN, WRITER), (2, WRITER)];
        let mut s = Scene::new(ANA, A, &members, None);
        let ben = s.id(BEN);
        s.write("s", ANA, P, hand_on(7, ben), None);
        s.write("on", ANA, A, vec![], Some(&["s"]));
        let made = s.named["s"];
        assert!(s.judge.is_hand_on(&made) && s.judge.not_yet_witnessed(&s.dag, &made));
        if before {
            s.write("k", ANA, A, keep(&s, ANA, P, &["s"]), Some(&["s"]));
            assert!(!s.judge.not_yet_witnessed(&s.dag, &made));
        }
        s.remove_phone(ANA);
        assert_eq!(s.successor(), before.then_some([7; 32]));
        if !before {
            s.write("k", ANA, A, keep(&s, ANA, P, &["s"]), Some(&["s"]));
            assert_eq!(s.successor(), Some([7; 32]));
        }
    }
}

/// A `succeed` whose new owner is its own writer is malformed (D334): it
/// ends nothing, and names nothing.
#[test]
fn a_hand_on_to_oneself_is_malformed() {
    let mut s = Scene::new(ANA, A, &[(ANA, OWNER)], None);
    let me = s.id(ANA);
    s.write("s", ANA, P, hand_on(7, me), None);
    assert!(s.none_valid(&["s"]));
    assert_eq!(s.successor(), None);
    s.write("w", ANA, A, app(), Some(&["genesis"]));
    assert!(s.all_valid(&["w"]));
}

#[test]
fn a_space_with_no_owner_never_ends() {
    // D106: only an owner succeeds a space. In one whose genesis names no
    // owner, a `succeed` is allowed to no role, so nothing names a
    // successor and nothing is closed, whoever writes one.
    let mut s = Scene::new(ANA, A, &[(ANA, WRITER), (BEN, WRITER)], None);
    assert_eq!(s.judge.owner(), None);
    assert!(s.judge.deciders().is_empty());
    s.write("m1", BEN, P, app(), None);
    s.write("add", ANA, A, add(&s, CY, READER), Some(&["m1"]));
    s.write("pa", ANA, A, succeed(7), Some(&["m1"]));
    s.write("m2", ANA, A, app(), Some(&["pa"]));
    s.write("pb", BEN, P, succeed(7), Some(&["m2"]));
    s.write("m3", BEN, P, app(), Some(&["pb"]));
    assert_eq!(
        s.valid(&["m1", "add", "pa", "m2", "pb", "m3"]),
        [true, false, false, true, false, true]
    );
    assert_eq!(s.successor(), None);
    let (pb, m3) = (s.named["pb"], s.named["m3"]);
    assert!(!s.judge.closes(&s.dag, &[pb]) && !s.judge.closes(&s.dag, &[m3]));
    let logs: Vec<&IdentityLog> = s.people.iter().map(|p| &p.log).collect();
    compare(&s.judge, &s.dag, &logs, "no owner");
}

#[test]
fn a_genesis_names_one_owner_its_author_or_none() {
    let shapes: [&[(usize, u64)]; 6] = [
        &[(ANA, OWNER), (BEN, OWNER)],  // two owners
        &[(ANA, WRITER), (BEN, OWNER)], // an owner who did not write it
        &[(ANA, WRITER), (BEN, ADMIN)], // no owner, yet an admin
        &[(BEN, WRITER)],               // its author is not in it
        &[(ANA, OWNER), (ANA, OWNER)],  // an owner named twice
        &[(ANA, WRITER), (BEN, 4)],     // a role there is not
    ];
    for members in shapes {
        let mut s = Scene::new(ANA, A, members, None);
        s.write("x", BEN, P, app(), None);
        assert!(s.none_valid(&["genesis", "x"]), "{members:?}");
        assert!(s.judge.validity().members.is_empty(), "{members:?}");
    }
    // what it holds besides its members is what its author's role allows
    let ana_id = people()[ANA].log.id();
    for (role, ops, good) in [
        (WRITER, app(), true),
        (READER, app(), false),
        (READER, vec![reach(&ana_id)], true),
        (READER, vec![reach(&[7; 32])], false),
        // `set_policy` and `set_protocol` are retired (D111, D112)
        (OWNER, vec![retired(6)], false),
        (WRITER, vec![retired(6)], false),
        (OWNER, vec![retired(9)], false),
        (OWNER, succeed(7), false),
        (OWNER, vec![SpaceOp::start(group::GROUP)], false),
    ] {
        let people = people();
        let ana = &people[ANA];
        let mut all = vec![
            SpaceOp::start(group::GROUP),
            SpaceOp::add_member(ana.log.id(), role),
        ];
        all.extend(ops);
        let head = *ana.log.dag().log_order().last().unwrap();
        let g = SpaceEntryBuilder::genesis(ana.log.id(), head, [1; 16])
            .ops(all)
            .sign(&ana.keys[A])
            .unwrap();
        let (mut dag, mut judge) = (Dag::new(), Judge::new());
        judge.set_state(&dag, ana.log.state());
        arrive(&mut judge, &mut dag, &g);
        let logs: Vec<&IdentityLog> = people.iter().map(|p| &p.log).collect();
        compare(&judge, &dag, &logs, "a genesis");
        assert_eq!(
            judge.validity().is_valid(&g.id()),
            good,
            "{role} {:?}",
            g.ops()
        );
    }
}

/// V2. Validity does not turn on the order entries arrive in. Ana's phone
/// wrote `x1`, her laptop built `y` on it, Ben built `z` on that, and both
/// her devices were then removed. Her `keep` lists `z` for the laptop: so
/// `y` counts, and `y`, counting, witnesses `x1`. That holds wherever the
/// `keep` comes among the others, and it used to fail where it came first:
/// what the `keep` made count when `z` arrived vouched for nothing in turn.
#[test]
fn what_a_keep_makes_count_vouches_in_turn_whenever_it_arrives() {
    const L: usize = 2; // the laptop, another device key
    let mut s = Scene::new(ANA, A, &[(ANA, OWNER), (BEN, WRITER)], None);
    s.write("x1", ANA, P, app(), Some(&["genesis"]));
    s.write("y", ANA, L, app(), Some(&["x1"]));
    s.write("z", BEN, P, app(), Some(&["y"]));
    s.write("w", ANA, A, keep(&s, ANA, L, &["z"]), Some(&["genesis"]));
    for device in [P, L] {
        let p = &mut s.people[ANA];
        let key = p.ids[device].fingerprint();
        p.log.remove_key(&p.ids[A], &key).unwrap();
    }
    s.judge.set_state(&s.dag, s.people[ANA].log.state());
    let all = ["x1", "y", "z", "w"];
    assert!(s.all_valid(&all));
    let logs: Vec<&IdentityLog> = s.people.iter().map(|p| &p.log).collect();
    let orders = [
        ["genesis", "x1", "y", "z", "w"],
        ["genesis", "x1", "y", "w", "z"],
        ["genesis", "x1", "w", "y", "z"],
        ["genesis", "w", "x1", "y", "z"],
    ];
    for order in orders {
        let (mut dag, mut judge) = (Dag::new(), Judge::new());
        for p in &s.people {
            judge.set_state(&dag, p.log.state());
        }
        for name in order {
            let e = s.dag.get(&s.named[name]).unwrap().clone();
            arrive(&mut judge, &mut dag, &e);
        }
        let valid: Vec<bool> = all
            .iter()
            .map(|n| judge.validity().valid.contains(&s.named[n]))
            .collect();
        assert_eq!(valid, [true; 4], "arriving as {order:?}");
        compare(&judge, &dag, &logs, &format!("arriving as {order:?}"));
        assert!(judge.validity().unwitnessed.is_empty(), "{order:?}");
    }
}

/// V4. A `keep` lists entries, and keeps what its author's removed key
/// wrote that is one of them or in their past. Asked of each waiting entry
/// against each listed one, that is (waiting) x (listed) walks of the
/// graph for one arriving entry: here a few hundred of each, which took
/// minutes. One walk from what is listed answers for all of them.
#[test]
fn a_keep_that_lists_much_costs_one_walk() {
    let size = |name: &str, or: usize| {
        let asked = std::env::var(name)
            .ok()
            .and_then(|v| v.parse::<usize>().ok());
        asked.unwrap_or(or)
    };
    let (waiting, chain) = (size("V4_WAITING", 300), size("V4_CHAIN", 1_500));
    let mut s = Scene::new(ANA, A, &[(ANA, OWNER), (BEN, READER)], None);
    let genesis = s.named["genesis"];
    let entry =
        |s: &Scene, who: usize, key: usize, parent: EntryId, n: usize, ops: Vec<SpaceOp>| {
            let p = &s.people[who];
            let head = *p.log.dag().log_order().last().unwrap();
            SpaceEntryBuilder::new(s.space, &[parent], p.log.id(), head, [1; 16])
                .ops(ops)
                .time(n as u64)
                .sign(&p.keys[key])
                .unwrap()
        };
    // Ben's phone writes off the genesis, and Ana writes a long chain.
    for n in 0..waiting {
        let e = entry(&s, BEN, P, genesis, n, vec![reach(&s.id(BEN))]);
        arrive(&mut s.judge, &mut s.dag, &e);
    }
    let mut listed = Vec::new();
    let mut last = genesis;
    for n in 0..chain {
        let e = entry(&s, ANA, A, last, n, app());
        last = e.id();
        listed.push(last);
        arrive(&mut s.judge, &mut s.dag, &e);
    }
    // The phone is removed: what it wrote waits. Then Ben keeps, for the
    // phone, entries none of which it wrote or built on.
    s.remove_phone(BEN);
    assert_eq!(s.judge.validity().unwitnessed.len(), waiting);
    let keeps = vec![SpaceOp::keep(s.people[BEN].keys[P].public_key(), &listed)];
    let keep = entry(&s, BEN, A, genesis, waiting, keeps);
    let began = std::time::Instant::now();
    arrive(&mut s.judge, &mut s.dag, &keep);
    let took = began.elapsed();
    eprintln!(
        "MEASURE a keep that lists {chain} entries arrived in {took:?}, with {waiting} waiting"
    );
    assert_eq!(s.judge.validity().unwitnessed.len(), waiting);
    assert!(took < std::time::Duration::from_secs(5), "{took:?}");
    // And it keeps what it should: one that lists the phone's own.
    let own: Vec<EntryId> = s
        .judge
        .validity()
        .unwitnessed
        .iter()
        .copied()
        .take(7)
        .collect();
    let keeps = vec![SpaceOp::keep(s.people[BEN].keys[P].public_key(), &own)];
    let keep = entry(&s, BEN, A, genesis, waiting + 1, keeps);
    arrive(&mut s.judge, &mut s.dag, &keep);
    assert_eq!(s.judge.validity().unwitnessed.len(), waiting - 7);
    if waiting * chain <= 10_000 {
        let logs: Vec<&IdentityLog> = s.people.iter().map(|p| &p.log).collect();
        compare(&s.judge, &s.dag, &logs, "a keep that lists much");
    }
}

#[test]
fn removed_device_entries_need_a_witness() {
    let mut s = Scene::new(ANA, A, &[(ANA, OWNER)], None);
    s.write("p1", ANA, P, app(), None); // seen by the laptop
    s.write("w", ANA, A, app(), None);
    s.write("p2", ANA, P, app(), Some(&["p1"])); // never seen
    s.remove_phone(ANA);
    assert_eq!(s.valid(&["p1", "p2"]), [true, false]);
    assert!(s.judge.validity().unwitnessed.contains(&s.named["p2"]));
    s.write("k", ANA, A, keep(&s, ANA, P, &["p2"]), None);
    assert!(s.all_valid(&["p2"]));
    assert!(s.judge.validity().unwitnessed.is_empty());
}

#[test]
fn a_removed_device_s_additions_fall_with_it() {
    // the one way an entry is voided from outside its own past: a signature
    // it rests on stops counting
    let mut s = Scene::new(ANA, A, &[(ANA, OWNER)], None);
    s.write("add", ANA, P, add(&s, BEN, WRITER), None);
    s.write("ben", BEN, P, app(), None);
    assert!(s.all_valid(&["add", "ben"]));
    s.remove_phone(ANA);
    assert!(s.none_valid(&["add", "ben"]) && !s.is_member(BEN, WRITER));
    s.write("k", ANA, A, keep(&s, ANA, P, &["add"]), None);
    assert!(s.all_valid(&["add", "ben"]) && s.is_member(BEN, WRITER));
}

#[test]
fn a_frozen_member_keeps_what_it_wrote_before_the_cut() {
    // D146: from its cut a frozen member is a non-member. What it wrote
    // citing a head before the cut stands, whenever it arrives; what cites
    // a head past it is held, kept but not applied, for good
    let mut s = Scene::new(ANA, A, &[(ANA, OWNER)], None);
    s.write("e1", ANA, A, add(&s, CY, WRITER), None);
    s.write("t1", CY, A, app(), None);
    let before = *s.people[CY].log.dag().log_order().last().unwrap();
    // Cy's root replaces itself twice, each without knowing of the other
    for n in [90, 91] {
        fork_root(&mut s.people[CY].log, CY, n, &before);
    }
    let frozen = s.people[CY].log.state();
    assert!(frozen.frozen);
    s.judge.set_state(&s.dag, frozen);
    s.write("t2", CY, A, app(), None);
    s.write_citing("t3", CY, A, app(), before);
    assert_eq!(s.valid(&["t1", "t2", "t3"]), [true, false, true]);
    let held = &s.judge.validity().held;
    assert!(held.contains(&s.named["t2"]) && held.len() == 1);
}

#[test]
fn an_id_says_who_signed() {
    // An entry's id covers its signing key. The same body signed by another
    // key is another entry, judged on its own: nobody can put their own
    // signature in place of an author's and pass it off as the same entry,
    // and nothing depends on which arrived first.
    let mut people = people();
    let head = *people[ANA].log.dag().log_order().last().unwrap();
    let ana_id = people[ANA].log.id();
    let g = SpaceEntryBuilder::genesis(ana_id, head, [1; 16])
        .op(SpaceOp::start(group::GROUP))
        .op(SpaceOp::add_member(ana_id, OWNER))
        .sign(&people[ANA].keys[A])
        .unwrap();
    let entry = |key: &SigningKey| {
        SpaceEntryBuilder::new(g.id(), &[g.id()], ana_id, head, [1; 16])
            .op(folder())
            .sign(key)
            .unwrap()
    };
    let hers = entry(&people[ANA].keys[A]);
    let forged = entry(&people[EVE].keys[A]);
    let phone = entry(&people[ANA].keys[P]);
    assert!(hers.id() != forged.id() && hers.id() != phone.id() && forged.id() != phone.id());
    assert_eq!(hers.record(), forged.record());
    // her own signature made again is the same entry
    let again = {
        let mut obj = hers.signed().clone();
        let key = &people[ANA].keys[A];
        let signature = key.sign_salted(&obj.signing_message(), &[3; 32]);
        obj.add_signature(ObjectSignature::new(key.public_key(), signature));
        SpaceEntry::from_signed(obj).unwrap()
    };
    assert_eq!(again.id(), hers.id());
    assert_ne!(again.encode(), hers.encode());
    // a signature moved from one to another is no signature
    let mut moved = hers.signed().clone();
    let theirs = forged.signed().signatures()[0].signature.clone();
    moved.add_signature(ObjectSignature::new(hers.signer(), theirs));
    assert!(SpaceEntry::from_signed(moved).is_err());

    let orders = [
        [&hers, &forged, &phone, &again],
        [&forged, &phone, &again, &hers],
        [&phone, &again, &hers, &forged],
    ];
    for order in orders {
        let (mut dag, mut judge) = (Dag::new(), Judge::new());
        for p in &people {
            judge.set_state(&dag, p.log.state());
        }
        arrive(&mut judge, &mut dag, &g);
        for e in order {
            arrive(&mut judge, &mut dag, e);
        }
        let logs: Vec<&IdentityLog> = people.iter().map(|p| &p.log).collect();
        compare(&judge, &dag, &logs, "signed by three keys");
        assert_eq!(dag.len(), 4);
        let valid = &judge.validity().valid;
        assert!(valid.contains(&hers.id()) && valid.contains(&phone.id()));
        assert!(!valid.contains(&forged.id()));
    }
    // The phone's falls with the phone, and hers does not.
    let (mut dag, mut judge) = (Dag::new(), Judge::new());
    for p in &people {
        judge.set_state(&dag, p.log.state());
    }
    for e in [&g, &forged, &phone, &hers] {
        arrive(&mut judge, &mut dag, e);
    }
    let ana = &mut people[ANA];
    let key = ana.ids[P].fingerprint();
    ana.log.remove_key(&ana.ids[A], &key).unwrap();
    judge.set_state(&dag, ana.log.state());
    let valid = &judge.validity().valid;
    assert!(valid.contains(&hers.id()) && !valid.contains(&phone.id()));
    let logs: Vec<&IdentityLog> = people.iter().map(|p| &p.log).collect();
    compare(&judge, &dag, &logs, "signed by three keys, and one removed");
}

#[test]
fn an_entry_signed_twice_has_two_sealed_forms_and_is_judged_once() {
    let people = people();
    let ana = &people[ANA];
    let enc = member_key();
    let (mut a, genesis) = Space::create(
        group::GROUP,
        &ana.log,
        &ana.keys[A],
        &[enc.public_key()],
        None,
    )
    .unwrap();
    let (id, first) = a
        .write_entry(&ana.log, &ana.keys[A], vec![folder()], None)
        .unwrap();
    let epoch = a
        .keyring()
        .get(&a.current_epoch().unwrap())
        .unwrap()
        .clone();
    let second = {
        let mut obj = a.entry(&id).unwrap().signed().clone();
        let signature = ana.keys[A].sign_salted(&obj.signing_message(), &[9; 32]);
        obj.add_signature(ObjectSignature::new(ana.keys[A].public_key(), signature));
        let again = SpaceEntry::from_signed(obj).unwrap();
        assert_eq!(again.id(), id);
        SealedEntry::seal(&again, &epoch, None).unwrap()
    };
    // two plaintexts, two nonces, two sealed ids; sealing either again
    // gives the same bytes
    assert_ne!(first.sealed_id(), second.sealed_id());
    assert_ne!(first.encode(), second.encode());
    for (one, other) in [(&first, &second), (&second, &first)] {
        let mut b = Space::open_genesis(&genesis, &[enc], Some(ana.log.state())).unwrap();
        assert!(matches!(
            b.receive(one.clone(), &[enc]).unwrap(),
            Inserted::Added(_)
        ));
        let state = b.state().canonical();
        assert_eq!(
            b.receive(other.clone(), &[enc]).unwrap(),
            Inserted::Duplicate
        );
        assert_eq!(
            b.receive(other.clone(), &[enc]).unwrap(),
            Inserted::Duplicate
        );
        // one entry, applied once, and both forms kept for whoever asks
        assert_eq!(b.dag().len(), 2);
        assert!(b.validity().is_valid(&id));
        assert_eq!(b.state().canonical(), state);
        let kept: HashSet<[u8; 32]> = b.sealed_entries().map(|(_, s)| s.sealed_id()).collect();
        assert_eq!(kept.len(), 3);
        assert!(kept.contains(&first.sealed_id()) && kept.contains(&second.sealed_id()));
    }
}

/// V5. Each sealed form of an entry that is held already is kept, once. To
/// tell whether a form is new it was compared with every other form kept,
/// hashing each again: N forms cost N squared hashes, here and at every
/// start. A form's id is now looked up.
#[test]
fn a_form_signed_again_is_told_from_those_kept_by_looking_it_up() {
    let asked = std::env::var("V5_FORMS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok());
    let forms = asked.unwrap_or(1_500);
    let people = people();
    let ana = &people[ANA];
    let enc = member_key();
    let (mut a, genesis) = Space::create(
        group::GROUP,
        &ana.log,
        &ana.keys[A],
        &[enc.public_key()],
        None,
    )
    .unwrap();
    let (id, first) = a
        .write_entry(&ana.log, &ana.keys[A], vec![folder()], None)
        .unwrap();
    let epoch = a
        .keyring()
        .get(&a.current_epoch().unwrap())
        .unwrap()
        .clone();
    let signed = a.entry(&id).unwrap().signed().clone();
    let again: Vec<SealedEntry> = (0..forms as u32)
        .map(|n| {
            let mut obj = signed.clone();
            let mut salt = [0u8; 32];
            salt[..4].copy_from_slice(&n.to_le_bytes());
            let signature = ana.keys[A].sign_salted(&obj.signing_message(), &salt);
            obj.add_signature(ObjectSignature::new(ana.keys[A].public_key(), signature));
            let e = SpaceEntry::from_signed(obj).unwrap();
            SealedEntry::seal(&e, &epoch, None).unwrap()
        })
        .collect();
    let mut b = Space::open_genesis(&genesis, &[enc], Some(ana.log.state())).unwrap();
    b.receive(first, &[enc]).unwrap();
    let mut took = Vec::new();
    for part in again.chunks(100) {
        let began = std::time::Instant::now();
        for form in part {
            assert_eq!(
                b.receive(form.clone(), &[enc]).unwrap(),
                Inserted::Duplicate
            );
        }
        took.push(began.elapsed());
    }
    let (start, end) = (took[0], took[took.len() - 1]);
    eprintln!("MEASURE of {forms} forms of one entry, the first hundred took {start:?} and the last {end:?}");
    assert_eq!(b.sealed_entries().count(), forms + 2);
    // each given again is held already
    assert_eq!(
        b.receive(again[7].clone(), &[enc]).unwrap(),
        Inserted::Duplicate
    );
    assert_eq!(b.sealed_entries().count(), forms + 2);
    // In a debug build a hundred take ten milliseconds, whichever hundred.
    let bound = start * 3 + std::time::Duration::from_millis(10);
    assert!(asked.is_some() || end < bound, "{start:?} then {end:?}");
}

/// D104: there are no extensions. An op whose key 0 is 32 bytes is an op
/// nobody defined, allowed to no role, before or after a protocol record of
/// the owner's that names one in its retired field 2; and the record
/// itself, `set_protocol`, is retired (D112): allowed to no role, the
/// owner's included.
#[test]
fn there_are_no_extension_ops_in_a_space_either() {
    let ext = || {
        vec![SpaceOp::from_record(
            Record::new().with(0, [0x11u8; 32]).with(1, 7u64),
        )]
    };
    let protocol = || {
        let old = Record::new().with(1, [0u8; 32]).with(
            2,
            cardinal_encoding::Value::list([cardinal_encoding::Value::Record(
                Record::new().with(1, [0x11u8; 32]).with(2, false),
            )]),
        );
        vec![SpaceOp::from_record(
            Record::new().with(0, 9u32).with(1, old),
        )]
    };
    let mut s = Scene::new(ANA, A, &[(ANA, OWNER), (BEN, WRITER), (CY, READER)], None);
    s.write("before", ANA, A, ext(), None);
    s.write("declared", ANA, A, protocol(), None);
    s.write("theirs", BEN, P, protocol(), None);
    s.write("owner", ANA, A, ext(), None);
    s.write("writer", BEN, P, ext(), None);
    s.write("reader", CY, P, ext(), None);
    s.write("after", BEN, P, app(), None);
    assert_eq!(
        s.valid(&["before", "declared", "theirs", "owner", "writer", "reader", "after"]),
        [false, false, false, false, false, false, true]
    );
    let logs: Vec<&IdentityLog> = s.people.iter().map(|p| &p.log).collect();
    compare(&s.judge, &s.dag, &logs, "no extension ops");
}

/// The review of 2026-11-22: a `keep` a key writes for itself keeps
/// nothing, even where another key of the person's built on it. Else a
/// phone could write a `succeed` and then such a keep, and the laptop,
/// building on it unknowingly, would keep the `succeed` its person never
/// confirmed.
#[test]
fn a_keep_for_its_own_key_keeps_nothing() {
    let mut s = Scene::new(ANA, A, &[(ANA, OWNER)], None);
    s.write("w", ANA, A, app(), None);
    s.write("end", ANA, P, hand_on(1, s.id(BEN)), None);
    s.write("self", ANA, P, keep(&s, ANA, P, &["end"]), Some(&["end"]));
    s.write("p", ANA, P, app(), Some(&["w"]));
    s.write("own", ANA, P, keep(&s, ANA, P, &["p"]), Some(&["p"]));
    // the laptop builds on the self-keep, and then the phone is removed:
    // the self-keep is witnessed, and what it lists is not kept by it
    s.write("on", ANA, A, app(), Some(&["self", "own"]));
    s.remove_phone(ANA);
    assert!(s.judge.validity().author_ok.contains(&s.named["self"]));
    assert!(!s.judge.validity().author_ok.contains(&s.named["end"]));
    assert!(
        s.judge.validity().author_ok.contains(&s.named["p"]),
        "witnessed"
    );
    // a keep the laptop writes for the phone keeps it
    s.write("k", ANA, A, keep(&s, ANA, P, &["end"]), Some(&["on"]));
    assert!(s.judge.validity().author_ok.contains(&s.named["end"]));
    let logs: Vec<&IdentityLog> = s.people.iter().map(|p| &p.log).collect();
    compare(&s.judge, &s.dag, &logs, "a keep for its own key");
}

/// An op whose number is retired, as earlier software wrote it: `set_policy`
/// (6, D111) with a policy, or `set_protocol` (9, D112) with a protocol
/// record naming the draft base.
fn retired(n: u32) -> SpaceOp {
    let field = match n {
        6 => Record::new().with(1, true),
        _ => Record::new().with(1, [0u8; 32]),
    };
    SpaceOp::from_record(Record::new().with(0, n).with(1, field))
}
