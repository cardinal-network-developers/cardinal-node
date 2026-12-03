//! Every method brings every device to the union, on every link, with
//! one peer and with three.

use cardinal_reconcile_bench::proto::{Config, Method, Node};
use cardinal_reconcile_bench::scenario::{id, size_small};
use cardinal_reconcile_bench::sim::{ns, Sim, PROFILES};
use cardinal_sync::{MemSet, SetStore};

fn run(receiver: &MemSet, peer: &MemSet, peers: usize, method: Method, link: usize, after: bool) {
    let p = PROFILES[link];
    let union: MemSet = receiver.iter().chain(peer.iter()).copied().collect();
    // Before: the daemon as on main. After: several wants in flight,
    // windows that grow, kept symbols.
    let cfg = Config {
        method,
        want_window: if after { 8 } else { 1 },
        first_symbols: 64,
        rtt_bytes: p.rate * p.rtt,
        kept: after,
        fetch_budget: 32 << 20,
        capped: true,
        notices: false,
        skip_held: false,
        own_order: false,
        adaptive: false,
    };
    let label = [9u8; 32];
    let mut nodes = vec![Node::new(0, label, cfg, receiver.clone(), size_small)];
    for j in 1..=peers {
        nodes.push(Node::new(j, label, cfg, peer.clone(), size_small));
    }
    let mut sim = Sim::new(nodes, p, union.len(), false, true, !after, 7);
    if after {
        sim = sim.with_window_growth();
    }
    let r = sim.run_all(ns(1e8));
    assert!(
        r.all_done.is_some(),
        "{} {} peers {}: {} vs {} (receiver)",
        p.name,
        method.name(),
        peers,
        union.len(),
        receiver.len()
    );
    assert!(r.first.is_some() || union.len() == receiver.len());
}

#[test]
fn every_method_converges() {
    let base = |a: u64, b: u64| (a..b).map(|n| id(0, n));
    let cases: Vec<(MemSet, MemSet)> = vec![
        (base(1, 3000).collect(), base(0, 3000).collect()),
        (
            base(0, 2900).chain((0..100).map(|n| id(1, n))).collect(),
            base(50, 3000).collect(),
        ),
        (MemSet::new(), base(0, 3000).collect()),
        (base(0, 40).collect(), base(0, 3000).collect()),
        (base(0, 3000).collect(), base(0, 40).collect()),
        (base(0, 3000).collect(), base(0, 3000).collect()),
    ];
    for (r, p) in &cases {
        for m in [
            Method::Drill,
            Method::Summary,
            Method::Riblt,
            Method::RibltPush,
        ] {
            for peers in [1, 3] {
                for link in [0, 2, 4] {
                    for after in [false, true] {
                        run(r, p, peers, m, link, after);
                    }
                }
            }
        }
    }
}
