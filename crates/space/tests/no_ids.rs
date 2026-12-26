//! Which of two concurrent entries comes first in log order, which their
//! ids decide, changes nothing of what is deleted
//! (`state.md#deletion-yields-to-concurrent-work`). It holds by two rules
//! together: a delete of what was deleted when it was written does nothing
//! (D355), and a delete makes no other yield (D358).

mod log;

use cardinal_encoding::{Record, Value};
use cardinal_space::entry::derived_id;
use cardinal_space::{NodeId, NodeKind, Profile, SpaceOp, State, ROOT};
use log::{create, Log};

/// Folder `f` with folder `g` with file `a`, and file `b` in `f`.
struct Tree {
    l: Log,
    last: [u8; 32],
    nodes: [NodeId; 4],
}

fn tree(salt: u64) -> Tree {
    let mut l = Log::new(Profile::FILES, salt);
    let start = [l.space];
    let under =
        |kind: u64, at, name| SpaceOp::create_under(NodeKind::Uint(kind), at, name, Record::new());
    let ops = vec![
        create(1, ROOT, "f", Record::new()),
        under(1, 0, "g"),
        under(2, 1, "a"),
        under(2, 0, "b"),
    ];
    let last = l.write(&start, ops);
    let nodes = [0, 1, 2, 3].map(|i| derived_id(&last, i));
    Tree { l, last, nodes }
}

/// xorshift64*
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        (self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) % n as u64) as usize
    }
}

/// What a state says of `nodes`, without what turns on ids alone: each
/// one's flags, and the first of them with the same delete number.
fn told(st: &State, nodes: &[NodeId]) -> Vec<(bool, bool, usize)> {
    let canonical = st.canonical();
    let numbers: std::collections::HashMap<Vec<u8>, u64> = canonical
        .list(1)
        .unwrap()
        .iter()
        .map(|r| r.as_record().unwrap())
        .map(|r| (r.bytes(1).unwrap().to_vec(), r.uint(6).unwrap()))
        .collect();
    let number = |n: &NodeId| numbers[&n[..]];
    let first = |n: &NodeId| match number(n) {
        0 => usize::MAX,
        k => nodes.iter().position(|m| number(m) == k).unwrap(),
    };
    let of = |n: &NodeId| {
        let x = st.node(n).unwrap();
        (x.deleted, x.delete_conflict, first(n))
    };
    nodes.iter().map(of).collect()
}

/// What is written after all of it does the same here and in a successor,
/// which has the canonical state alone to go by.
fn goes_on_alike(l: &Log, nodes: &[NodeId], rng: &mut Rng) {
    let st = l.state();
    for _ in 0..4 {
        let mut here = l.again();
        let mut next = Log::succeeding(l.profile, 7, &st);
        let mut on = (here.dag.heads(), vec![next.space]);
        for _ in 0..5 {
            let n = nodes[rng.below(nodes.len())];
            let op = match rng.below(7) {
                0..=2 => SpaceOp::delete(n),
                3..=5 => SpaceOp::restore(n),
                _ => SpaceOp::delete_beside(n),
            };
            on.0 = vec![here.write(&on.0, vec![op.clone()])];
            on.1 = vec![next.write(&on.1, vec![op])];
            assert_eq!(told(&here.state(), nodes), told(&next.state(), nodes));
        }
    }
}

/// Random histories of creates, sets, deletes and restores, each written
/// with several salts: which of two concurrent entries comes first in log
/// order, which the ids decide, changes nothing of what is deleted, of what
/// is in a delete conflict, or of what one restore would bring back.
#[test]
fn no_outcome_of_a_delete_turns_on_ids() {
    let (mut gone, mut kept) = (0, 0);
    for seed in 1..=160u64 {
        let mut first: Option<Vec<(bool, bool, usize)>> = None;
        for salt in 1..=5u64 {
            let mut rng = Rng(seed);
            let mut t = tree(salt * 1000 + seed);
            let mut nodes = t.nodes.to_vec();
            // which entries made them, and what each device has seen
            let mut made = vec![t.last; 4];
            let mut heads = vec![vec![t.last]; 3];
            for _ in 0..14 {
                let who = rng.below(3);
                if rng.below(3) == 0 {
                    let from = heads[rng.below(3)].clone();
                    let mut all: Vec<_> = heads[who].iter().chain(&from).copied().collect();
                    all.dedup();
                    let dag = &t.l.dag;
                    let last = |x: &[u8; 32]| !all.iter().any(|y| dag.is_ancestor(x, y));
                    let mut left: Vec<_> = all.iter().filter(|x| last(x)).copied().collect();
                    let order = |x: &[u8; 32]| t.l.written(x);
                    left.sort_by_key(order);
                    left.dedup();
                    heads[who] = left;
                    continue;
                }
                let on = heads[who].clone();
                let dag = &t.l.dag;
                let seen = |e: &[u8; 32]| on.iter().any(|h| dag.is_ancestor_or_self(e, h));
                let there: Vec<usize> = (0..nodes.len()).filter(|i| seen(&made[*i])).collect();
                let n = nodes[there[rng.below(there.len())]];
                let what = rng.below(9);
                let op = match what {
                    0..=3 => SpaceOp::delete(n),
                    4 | 5 => SpaceOp::restore(n),
                    6 => SpaceOp::delete_beside(n),
                    7 => SpaceOp::set(n, 1, Some(Value::from(1u32))),
                    _ => create(1, n, "new", Record::new()),
                };
                let e = t.l.write(&on, vec![op]);
                if what == 8 {
                    nodes.push(derived_id(&e, 0));
                    made.push(e);
                }
                heads[who] = vec![e];
            }
            let told = told(&t.l.state(), &nodes);
            if salt == 1 {
                goes_on_alike(&t.l, &nodes, &mut rng);
            }
            gone += told.iter().filter(|n| n.0).count();
            kept += told.iter().filter(|n| n.1).count();
            match &first {
                None => first = Some(told),
                Some(first) => assert_eq!(*first, told, "seed {seed}, salt {salt}"),
            }
        }
    }
    assert!(gone > 400 && kept > 40, "{gone} deleted, {kept} kept");
}
