//! Property: replicas that write concurrently and exchange entries in any
//! order converge to the same state, and incremental updates give the same
//! state as computing from scratch.

use cardinal_crypto::{HybridKeyPair, RecoveryPhrase};
use cardinal_encoding::Value;
use cardinal_identity::{Created, DeviceKeys, IdentityLog, Power};
use cardinal_space::files::{self, Content};
use cardinal_space::{reach_node_id, NodeId, NodeKind, Profile, Space, SpaceOp, State, ROOT};
use proptest::prelude::*;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn shuffle<T>(&mut self, v: &mut [T]) {
        for i in (1..v.len()).rev() {
            let j = self.below(i + 1);
            v.swap(i, j);
        }
    }
}

const NAMES: [&str; 4] = ["a", "b", "a.txt", "c"];

fn random_ops(rng: &mut Rng, st: &State, me: &[u8; 32]) -> Vec<SpaceOp> {
    let reach = reach_node_id(me);
    let mut nodes: Vec<NodeId> = st.nodes().map(|n| n.id).collect();
    nodes.sort();
    let folders: Vec<NodeId> = std::iter::once(ROOT)
        .chain(
            nodes
                .iter()
                .copied()
                .filter(|n| st.node(n).unwrap().kind == NodeKind::Uint(files::FOLDER)),
        )
        .collect();
    let filez: Vec<NodeId> = nodes
        .iter()
        .copied()
        .filter(|n| st.node(n).unwrap().kind == NodeKind::Uint(files::FILE))
        .collect();
    let mut ops = Vec::new();
    for _ in 0..1 + rng.below(4) {
        let folder = folders[rng.below(folders.len())];
        let name = NAMES[rng.below(NAMES.len())];
        let content = Content::Inline(vec![rng.below(256) as u8]);
        let op = match rng.below(29) {
            0..=4 => files::create_folder(folder, name),
            5..=8 => files::create_file(folder, name, &content, 0o644, None),
            9..=12 if !filez.is_empty() => {
                files::set_content(filez[rng.below(filez.len())], &content)
            }
            13..=15 if !nodes.is_empty() => {
                SpaceOp::mv(nodes[rng.below(nodes.len())], folder, name)
            }
            16..=17 if !nodes.is_empty() => SpaceOp::delete(nodes[rng.below(nodes.len())]),
            18 if !nodes.is_empty() => SpaceOp::restore(nodes[rng.below(nodes.len())]),
            19 if !nodes.is_empty() => SpaceOp::delete_beside(nodes[rng.below(nodes.len())]),
            // what no table gives a meaning: a kind nobody knows, and
            // nodes put in and moved into files and into those
            23 => SpaceOp::create(NodeKind::Uint(77), folder, name, Default::default()),
            24 if !nodes.is_empty() => {
                let anywhere = nodes[rng.below(nodes.len())];
                match rng.below(3) {
                    0 => files::create_folder(anywhere, name),
                    1 => files::create_file(anywhere, name, &content, 0o644, None),
                    _ => SpaceOp::create(NodeKind::Uint(77), anywhere, name, Default::default()),
                }
            }
            25 if nodes.len() > 1 => SpaceOp::mv(
                nodes[rng.below(nodes.len())],
                nodes[rng.below(nodes.len())],
                name,
            ),
            // a node under one that an earlier op of the same entry made,
            // by its index: any place before this one, a `create` or not,
            // and now and then this place or a later one, which names
            // nothing and puts the whole entry out of the state
            26..=28 => {
                let place = ops.len() as u32;
                let index = match rng.below(8) {
                    0 => place + rng.below(2) as u32,
                    _ if place > 0 => rng.below(place as usize) as u32,
                    _ => 0,
                };
                match rng.below(3) {
                    0 if !nodes.is_empty() => {
                        SpaceOp::mv_under(nodes[rng.below(nodes.len())], index, name)
                    }
                    1 => SpaceOp::create_under(NodeKind::Uint(files::FILE), index, name, {
                        let content = content.to_value();
                        cardinal_encoding::Record::new().with(files::FILE_CONTENT, content)
                    }),
                    _ => SpaceOp::create_under(
                        NodeKind::Uint(files::FOLDER),
                        index,
                        name,
                        Default::default(),
                    ),
                }
            }
            // this person's reach node, which every replica here writes:
            // set, set beside, cleared, and named in a way that puts the
            // whole entry out of the state
            20..=22 => {
                let key = 1 + rng.below(2) as u64;
                let value = Some(Value::from(rng.below(256) as u64));
                match rng.below(8) {
                    0 => SpaceOp::set(reach, key, None),
                    1 => SpaceOp::set_beside(reach, key, value),
                    2 => SpaceOp::delete(reach),
                    _ => SpaceOp::set(reach, key, value),
                }
            }
            _ => files::create_folder(ROOT, name),
        };
        ops.push(op);
    }
    ops
}

/// Whether the state as kept is, field for field and in the order entries
/// were applied, what computing it from scratch gives.
fn check_against_scratch(sp: &Space) {
    let valid = &sp.validity().valid;
    let full = State::compute(Profile::FILES, sp.dag(), valid);
    let kept = sp.state();
    assert_eq!(kept.canonical(), full.canonical(), "kept differs");
    assert_eq!(kept.applied(), full.applied(), "applied differs");
    let set = |i: &mut dyn Iterator<Item = &cardinal_identity::EntryId>| {
        let mut v: Vec<_> = i.copied().collect();
        v.sort();
        v
    };
    assert_eq!(set(&mut kept.accepted()), set(&mut full.accepted()));
    assert_eq!(set(&mut kept.rejected()), set(&mut full.rejected()));
}

fn deliver(rng: &mut Rng, from: &Space, to: &mut Space, keys: &HybridKeyPair, each: bool) {
    let mut missing: Vec<_> = from
        .dag()
        .log_order()
        .iter()
        .filter(|id| !to.dag().contains(id))
        .copied()
        .collect();
    rng.shuffle(&mut missing);
    for id in missing {
        let was = to.stats().inserted;
        to.receive(from.sealed(&id).unwrap().clone(), &[keys])
            .unwrap();
        if each {
            check_against_scratch(to);
            if to.stats().inserted > was {
                note_taken(to, &id);
            }
        }
    }
}

std::thread_local! {
    /// Entries taken in without working the state out again, by what they
    /// do: creates and sets only, beside a concurrent delete, a move, a
    /// delete, a restore; and entries that became valid late.
    static TAKEN: std::cell::Cell<[u64; 6]> = const { std::cell::Cell::new([0; 6]) };
}

fn taken(i: usize, by: u64) {
    TAKEN.with(|t| {
        let mut v = t.get();
        v[i] += by;
        t.set(v);
    });
}

fn note_taken(sp: &Space, id: &cardinal_identity::EntryId) {
    use cardinal_space::entry::SpaceOpBody;
    let e = sp.entry(id).unwrap();
    let has = |f: &dyn Fn(&SpaceOpBody) -> bool| e.ops().iter().any(|op| f(op.body()));
    let kind =
        if has(&|b| matches!(b, SpaceOpBody::Move { .. })) {
            2
        } else if has(&|b| matches!(b, SpaceOpBody::Delete { beside: false, .. })) {
            3
        } else if has(&|b| matches!(b, SpaceOpBody::Restore { .. })) {
            4
        } else {
            // beside a concurrent delete, or not
            let dag = sp.dag();
            let beside =
                dag.log_order().iter().any(|y| {
                    y != id
                        && !dag.is_ancestor(y, id)
                        && sp.state().is_accepted(y)
                        && sp.entry(y).unwrap().ops().iter().any(|op| {
                            matches!(op.body(), SpaceOpBody::Delete { beside: false, .. })
                        })
                });
            usize::from(beside)
        };
    taken(kind, 1);
}

/// Returns (field conflicts, delete conflicts, deleted nodes, appended,
/// recomputed, inserted). With `each`, the state is checked against
/// computing it from scratch after every entry taken. Of `seldom` steps one,
/// on average, brings a replica what another has: the more, the longer they
/// write apart.
fn run(seed: u64, replicas: usize, steps: usize, each: bool, seldom: usize) -> [u64; 6] {
    let mut rng = Rng(seed | 1);
    let d0 = DeviceKeys::generate();
    let Created {
        mut log,
        encryption,
        ..
    } = IdentityLog::create_with(
        RecoveryPhrase::from_entropy(&[seed as u8; 32]),
        &d0,
        HybridKeyPair::generate(),
    )
    .unwrap();
    // the log as it was before the other devices were added
    let early = log.state();
    let mut devices = vec![d0];
    for _ in 1..replicas {
        let d = DeviceKeys::generate();
        log.add_key(
            &devices[0].signing,
            &d.request(&log.id(), Power::Device).unwrap(),
            Some(&encryption),
        )
        .unwrap();
        log.list_space_key(&d).unwrap();
        devices.push(d);
    }
    let (first, genesis) = Space::create(
        Profile::FILES,
        &log,
        &devices[0].space,
        &[encryption.public_key()],
        None,
    )
    .unwrap();
    let mut spaces = vec![first];
    for _ in 1..replicas {
        spaces.push(Space::open_genesis(&genesis, &[&encryption], Some(log.state())).unwrap());
    }
    for _ in 0..steps {
        let r = rng.below(replicas);
        if rng.below(seldom) == 0 {
            let s = rng.below(replicas);
            if s != r {
                let (a, b) = if s < r {
                    let (x, y) = spaces.split_at_mut(r);
                    (&x[s], &mut y[0])
                } else {
                    let (x, y) = spaces.split_at_mut(s);
                    (&y[0], &mut x[r])
                };
                deliver(&mut rng, a, b, &encryption, each);
            }
        } else {
            let ops = random_ops(&mut rng, spaces[r].state(), &log.id());
            spaces[r].write(&log, &devices[r].space, ops, None).unwrap();
        }
    }
    // everyone gets everything, in random orders
    for r in 0..replicas {
        for s in 0..replicas {
            if r != s {
                let from = std::mem::replace(
                    &mut spaces[s],
                    Space::open_genesis(&genesis, &[&encryption], Some(log.state())).unwrap(),
                );
                deliver(&mut rng, &from, &mut spaces[r], &encryption, each);
                spaces[s] = from;
            }
        }
    }
    // A replica that holds the log as it was at first: what the other
    // devices wrote is not stored, since their keys are not listed yet
    // (`spaces.md#authors`, D207), and is taken when it comes again once
    // the log comes, part way.
    if each {
        let mut late = Space::open_genesis(&genesis, &[&encryption], Some(early)).unwrap();
        let mut all: Vec<_> = spaces[0].dag().log_order()[1..].to_vec();
        rng.shuffle(&mut all);
        let half = all.len() / 2;
        let mut refused = Vec::new();
        for (k, id) in all.iter().enumerate() {
            let s = spaces[0].sealed(id).unwrap().clone();
            match late.receive(s.clone(), &[&encryption]) {
                Ok(_) => {}
                Err(cardinal_space::Error::KeyNotListed(_)) => {
                    assert!(!late.dag().contains(id), "not stored");
                    refused.push(s);
                }
                Err(e) => panic!("{e}"),
            }
            if k + 1 == half {
                let was = late.stats().inserted;
                late.set_identity(log.state());
                for s in refused.drain(..) {
                    late.receive(s, &[&encryption]).unwrap();
                }
                taken(5, late.stats().inserted - was);
            }
            check_against_scratch(&late);
        }
        assert!(refused.is_empty());
        assert_eq!(late.state().canonical(), spaces[0].state().canonical());
    }
    // a fresh replica receiving everything at once, shuffled
    let mut fresh = Space::open_genesis(&genesis, &[&encryption], Some(log.state())).unwrap();
    deliver(&mut rng, &spaces[0], &mut fresh, &encryption, each);
    // and one that adds them all with no log at hand, and judges them once
    // at the end, as a holder reads what it has stored
    let mut whole = Space::open_genesis(&genesis, &[&encryption], None).unwrap();
    for (_, s) in spaces[0].sealed_entries() {
        whole
            .receive_against(s.clone(), &[&encryption], &[log.state()])
            .unwrap();
    }
    whole.set_identities([log.state()]);
    // and one that takes them in lots of any size, in any order
    let mut lots = Space::open_genesis(&genesis, &[&encryption], Some(log.state())).unwrap();
    let mut all: Vec<_> = spaces[0].sealed_entries().map(|(_, s)| s.clone()).collect();
    all.sort_by_key(|s| s.sealed_id());
    rng.shuffle(&mut all);
    while !all.is_empty() {
        let most = 1 << rng.below(8);
        let n = 1 + rng.below(all.len().min(most));
        let was = lots.stats().recomputed;
        let took = lots.receive_together(all.split_off(all.len() - n), &[&encryption]);
        assert!(took.iter().all(|(_, r)| r.is_ok()));
        assert!(lots.stats().recomputed <= was + 1, "once at most");
        check_against_scratch(&lots);
    }
    let want = spaces[0].state().canonical();
    for s in spaces.iter().chain([&fresh, &whole, &lots]) {
        assert_eq!(s.dag().len(), spaces[0].dag().len());
        assert_eq!(
            s.state().canonical(),
            want,
            "replicas diverged (seed {seed})"
        );
        let full = State::compute(Profile::FILES, s.dag(), &s.validity().valid);
        assert_eq!(full.canonical(), want, "incremental differs (seed {seed})");
        let plain =
            State::compute_by_definition(Profile::FILES, None, s.dag(), &s.validity().valid);
        assert_eq!(plain.canonical(), want, "shared work differs (seed {seed})");
    }
    let st = spaces[0].state();
    let stats: Vec<_> = spaces.iter().map(|s| s.stats()).collect();
    let reach_conflicts = (1..=2)
        .filter(|k| st.reach_values(&log.id(), *k).len() > 1)
        .count();
    [
        st.nodes()
            .filter(|n| n.fields.values().any(|v| v.len() > 1))
            .count() as u64
            + reach_conflicts as u64,
        st.nodes().filter(|n| n.delete_conflict).count() as u64,
        st.nodes().filter(|n| n.deleted).count() as u64,
        stats.iter().map(|s| s.appended).sum(),
        stats.iter().map(|s| s.recomputed).sum(),
        stats.iter().map(|s| s.inserted).sum(),
    ]
}

#[test]
fn converges_fixed_seeds() {
    // Keys are random, so how often each case comes up varies: content
    // conflicts are rare (2 to 7 in 8 seeds). Run 8 seeds, and more until
    // every case has come up.
    let mut total = [0u64; 5];
    for seed in 1..=64 {
        let r = run(seed, 3, 50, false, 3);
        for i in 0..5 {
            total[i] += r[i];
        }
        if seed >= 8 && total.iter().all(|&t| t > 0) {
            break;
        }
    }
    eprintln!("conflicts, delete conflicts, deleted, appended, recomputed: {total:?}");
    // the histories exercise what they are meant to
    assert!(total.iter().all(|&t| t > 0), "{total:?}");
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]
    #[test]
    fn converges(seed in any::<u64>(), replicas in 2usize..5, steps in 10usize..60) {
        run(seed, replicas, steps, false, 3);
    }

    /// `state.md#cost`: an entry taken in touching only the nodes it
    /// touches leaves the state that computing it again gives, after every
    /// entry of random histories.
    #[test]
    fn each_entry_leaves_what_computing_again_gives(
        seed in any::<u64>(),
        replicas in 2usize..5,
        steps in 10usize..60,
    ) {
        run(seed, replicas, steps, true, 3);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(8))]
    /// The same, where each has written much that the others have not seen.
    #[test]
    fn written_apart_each_entry_leaves_what_computing_again_gives(
        seed in any::<u64>(),
        replicas in 2usize..4,
        steps in 60usize..110,
    ) {
        run(seed, replicas, steps, true, 60);
    }
}

/// The same, over fixed seeds, until entries have been taken in each way.
#[test]
fn each_entry_leaves_what_computing_again_gives_fixed_seeds() {
    let (mut inserted, mut recomputed) = (0, 0);
    TAKEN.with(|t| t.set([0; 6]));
    for seed in 1..=64 {
        let r = run(seed, 3, 50, true, 3);
        inserted += r[5];
        recomputed += r[4];
        let by_kind = TAKEN.with(|t| t.get());
        if seed >= 8 && by_kind.iter().all(|n| *n > 0) && recomputed > 0 {
            break;
        }
    }
    let by_kind = TAKEN.with(|t| t.get());
    eprintln!(
        "inserted {inserted}, recomputed {recomputed}; taken in: creates and sets {}, \
         beside a concurrent delete {}, moves {}, deletes {}, restores {}, valid late {}",
        by_kind[0], by_kind[1], by_kind[2], by_kind[3], by_kind[4], by_kind[5]
    );
    // every way in has been taken, and checked after every entry
    assert!(by_kind.iter().all(|n| *n > 0), "{by_kind:?}");
    assert!(recomputed > 0);
}
