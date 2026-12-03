//! Two in-memory peers reconcile random overlapping sets by exchanges
//! (`sync.md#an-exchange`), every message encoded and decoded on the way,
//! with and without a stripe to push and `push me`.
//!
//! The large cases are ignored by default; run them in release:
//!
//! ```text
//! cargo test --release -p cardinal-sync --test converge -- --ignored --nocapture
//! ```

use std::time::Instant;

use cardinal_sync::exchange::{choose_push, first_symbols, Opener, Responder, Step, Tuning};
use cardinal_sync::{answer_want, want_messages, Id, MemSet, Message, SetStore, Stripe};
use proptest::prelude::*;

/// Deterministic ids: BLAKE3 of a seed and a counter.
fn id(seed: u64, n: u64) -> Id {
    let mut h = blake3::Hasher::new();
    h.update(&seed.to_le_bytes());
    h.update(&n.to_le_bytes());
    *h.finalize().as_bytes()
}

#[derive(Debug, Default)]
struct Outcome {
    /// What each side learned it lacks, by list or by push.
    a_lacks: Vec<Id>,
    b_lacks: Vec<Id>,
    /// Of those, pushed.
    a_pushed: usize,
    b_pushed: usize,
    round_trips: u64,
    bytes_a: u64,
    bytes_b: u64,
}

fn rt(m: &Message, bytes: &mut u64) -> Message {
    let e = m.encode();
    *bytes += e.len() as u64;
    Message::decode(&e).unwrap()
}

/// One exchange: `a` opens, naming `stripe`; each side asks the other to
/// push what it lacks if `ask`.
fn exchange(a: &MemSet, b: &MemSet, first: usize, stripe: Option<Stripe>, ask: bool) -> Outcome {
    let label = [3u8; 32];
    let (mut o, first) = Opener::new(label, a.clone(), None, first, stripe);
    let mut r = Responder::new(label, b.clone(), Tuning::default());
    let mut out = Outcome::default();
    // What is in flight each way: messages, or objects by id.
    enum Item {
        M(Message),
        Objects(Vec<Id>),
    }
    let mut to_b: Vec<Item> = first.into_iter().map(Item::M).collect();
    let mut to_a: Vec<Item> = Vec::new();
    while !to_b.is_empty() || !to_a.is_empty() {
        out.round_trips += 1;
        assert!(out.round_trips < 1000, "no end");
        for item in std::mem::take(&mut to_b) {
            match item {
                Item::Objects(ids) => {
                    let objs: Vec<_> = ids.iter().map(|i| (Some(*i), 64)).collect();
                    r.on_objects(&objs).unwrap();
                    out.b_pushed += ids.len();
                    out.b_lacks.extend(ids);
                }
                Item::M(m) => match r.on_message(&rt(&m, &mut out.bytes_a)).unwrap() {
                    Step::Send(ms) => to_a.extend(ms.into_iter().map(Item::M)),
                    Step::Difference {
                        lack,
                        they_lack,
                        stripe,
                    } => {
                        let asked = if ask { lack.clone() } else { Vec::new() };
                        if !ask {
                            out.b_lacks.extend(&lack);
                        }
                        let pushed = stripe
                            .map(|s| choose_push(&they_lack, s, |_| Some(64)))
                            .unwrap_or_default();
                        let msgs = r.answer(asked.clone(), pushed.clone());
                        let n_ask = if asked.is_empty() {
                            0
                        } else {
                            asked.len().div_ceil(1900)
                        };
                        let mut msgs = msgs.into_iter();
                        to_a.extend(msgs.by_ref().take(n_ask).map(Item::M));
                        if !pushed.is_empty() {
                            to_a.push(Item::Objects(pushed));
                        }
                        to_a.extend(msgs.map(Item::M));
                    }
                    Step::PushAsked(ids) => to_a.push(Item::Objects(ids)),
                    Step::Lacks(ids) => out.b_lacks.extend(ids),
                    Step::Nothing => {}
                },
            }
        }
        for item in std::mem::take(&mut to_a) {
            match item {
                Item::Objects(ids) => {
                    let objs: Vec<_> = ids.iter().map(|i| (Some(*i), 64)).collect();
                    o.on_objects(&objs).unwrap();
                    out.a_pushed += ids.len();
                    out.a_lacks.extend(ids);
                }
                Item::M(m) => match o.on_message(&rt(&m, &mut out.bytes_b)).unwrap() {
                    Step::Send(ms) => to_b.extend(ms.into_iter().map(Item::M)),
                    Step::Difference { lack, .. } => {
                        let asked = if ask { lack.clone() } else { Vec::new() };
                        if !ask {
                            out.a_lacks.extend(&lack);
                        }
                        to_b.extend(o.found(asked).into_iter().map(Item::M));
                    }
                    Step::PushAsked(ids) => to_b.push(Item::Objects(ids)),
                    Step::Lacks(ids) => out.a_lacks.extend(ids),
                    Step::Nothing => {}
                },
            }
        }
    }
    out.a_lacks.sort();
    out.b_lacks.sort();
    out
}

fn diff(x: &MemSet, y: &MemSet) -> Vec<Id> {
    x.iter().filter(|i| !y.contains(i)).copied().collect()
}

fn overlapping(n: u64, diff_frac: f64, seed: u64) -> (MemSet, MemSet) {
    let d = ((n as f64) * diff_frac) as u64;
    let a = (0..n).map(|i| id(seed, i)).collect();
    let b = (d / 2..n + d - d / 2).map(|i| id(seed, i)).collect();
    (a, b)
}

fn check(a: &MemSet, b: &MemSet, first: usize, stripe: Option<Stripe>, ask: bool) -> Outcome {
    let out = exchange(a, b, first, stripe, ask);
    assert_eq!(out.a_lacks, diff(b, a), "what a lacks");
    assert_eq!(out.b_lacks, diff(a, b), "what b lacks");
    out
}

#[test]
fn moderate_sets() {
    for (n, d) in [
        (1000u64, 0.0),
        (1000, 0.01),
        (10_000, 0.001),
        (10_000, 0.1),
        (3000, 1.0),
    ] {
        let (a, b) = overlapping(n, d, n ^ 7);
        for stripe in [None, Some(Stripe::ALL)] {
            let t = Instant::now();
            let o = check(
                &a,
                &b,
                first_symbols(64.0 * 1024.0),
                stripe,
                stripe.is_some(),
            );
            eprintln!(
                "{n} ids, {d}: {} round trips, {} + {} bytes, pushed {} and {}, {:?}",
                o.round_trips,
                o.bytes_a,
                o.bytes_b,
                o.a_pushed,
                o.b_pushed,
                t.elapsed()
            );
        }
    }
}

#[test]
#[ignore]
fn large_sets() {
    for (n, d) in [(1_000_000u64, 0.0001), (1_000_000, 0.01), (200_000, 0.5)] {
        let (a, b) = overlapping(n, d, n);
        let t = Instant::now();
        let o = check(
            &a,
            &b,
            first_symbols(256.0 * 1024.0),
            Some(Stripe::ALL),
            true,
        );
        eprintln!(
            "{n} ids, {d}: {} round trips, {} + {} bytes, {:?}",
            o.round_trips,
            o.bytes_a,
            o.bytes_b,
            t.elapsed()
        );
    }
}

#[test]
fn disjoint_and_one_sided() {
    let a: MemSet = (0..500).map(|i| id(1, i)).collect();
    let b: MemSet = (0..700).map(|i| id(2, i)).collect();
    let empty = MemSet::new();
    for (x, y) in [(&a, &b), (&a, &empty), (&empty, &b), (&empty, &empty)] {
        for first in [1, 128, 4096] {
            check(x, y, first, None, false);
            check(x, y, first, Some(Stripe::ALL), true);
        }
    }
}

/// What an exchange lists, fetched with `want`, makes the sets equal.
#[test]
fn exchange_then_fetch() {
    let (a, b) = overlapping(5000, 0.05, 11);
    let out = exchange(&a, &b, 256, None, false);
    let mut b2 = b.clone();
    for m in want_messages([3; 32], &out.b_lacks) {
        let Message::Want { ids, .. } = m else {
            unreachable!()
        };
        for reply in answer_want([3; 32], &ids, |id| a.contains(id).then(|| id.to_vec())) {
            let Message::Objects { objects, .. } = reply else {
                unreachable!()
            };
            for o in objects {
                b2.insert(o.try_into().unwrap());
            }
        }
    }
    assert!(diff(&a, &b2).is_empty());
}

/// Several peers, each named a different stripe: each pushes its part,
/// and together they push what the opener lacks once.
#[test]
fn stripes_split_a_push() {
    let (a, b) = overlapping(4000, 0.0, 5);
    let new: MemSet = (0..2000).map(|i| id(9, i)).collect();
    let mut b2 = b.clone();
    b2.extend_from(new.iter().copied());
    let mut pushed = 0;
    for j in 0..3 {
        let s = Stripe {
            index: j,
            of: 3,
            at_most: None,
        };
        let out = exchange(&a, &b2, 512, Some(s), false);
        pushed += out.a_pushed;
        assert_eq!(out.a_lacks, new.iter().copied().collect::<Vec<_>>());
    }
    assert_eq!(pushed, 2000);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    fn converges(
        n in 0u64..3000,
        only_a in 0u64..300,
        only_b in 0u64..300,
        seed in any::<u64>(),
        first in 1usize..600,
        push in any::<bool>(),
    ) {
        let a: MemSet = (0..n).chain(10_000..10_000 + only_a).map(|i| id(seed, i)).collect();
        let b: MemSet = (0..n).chain(20_000..20_000 + only_b).map(|i| id(seed, i)).collect();
        let stripe = push.then_some(Stripe::ALL);
        let out = exchange(&a, &b, first, stripe, push);
        prop_assert_eq!(out.a_lacks, diff(&b, &a));
        prop_assert_eq!(out.b_lacks, diff(&a, &b));
    }

    #[test]
    fn clustered_ids(
        n in 1u64..2000,
        k in 1u64..50,
        first in 1usize..300,
    ) {
        // Ids that share long prefixes: the first bytes equal.
        let mk = |i: u64| {
            let mut x = [0u8; 32];
            x[24..].copy_from_slice(&i.to_be_bytes());
            x
        };
        let a: MemSet = (0..n).map(mk).collect();
        let b: MemSet = (k..n + k).map(mk).collect();
        let out = exchange(&a, &b, first, Some(Stripe::ALL), false);
        prop_assert_eq!(out.a_lacks, diff(&b, &a));
        prop_assert_eq!(out.b_lacks, diff(&a, &b));
    }
}
