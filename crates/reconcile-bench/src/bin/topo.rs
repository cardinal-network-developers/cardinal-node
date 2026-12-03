//! Two measurements of devices linked to each other, not only to one
//! receiver (`benchmarks/reconcile.md`, "Slow and mixed links"):
//!
//! - `slow-source`: one device on a slow link holds new entries three peers
//!   lack; the three are linked to each other by fast links, and every
//!   device reconciles with every other at once, passing news on. What the
//!   slow device sends, for each entry, is the question: about once, or once
//!   per peer.
//! - `mixed`: a new device and two peers that hold the same set, one on a
//!   fast link and one on a slow one. Whether the slow one sets the pace.
//!
//! ```text
//! topo --scenario slow-source --new 1000
//! topo --scenario mixed
//! ```

use cardinal_reconcile_bench::proto::{Config, Method, Node, PeerId};
use cardinal_reconcile_bench::scenario::{id, size_small};
use cardinal_reconcile_bench::sim::{ns, Profile, Sim, PROFILES};
use cardinal_sync::{MemSet, SetStore};

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1).cloned())
}

/// A slow link: 1.5 Mbit/s each way, an 80 ms round trip.
const SLOW: Profile = Profile {
    name: "slow",
    rtt: 0.080,
    rate: 1.5e6 / 8.0,
    loss: 0.0,
};

fn internet() -> Profile {
    PROFILES[1]
}

fn first_for(p: &Profile) -> usize {
    ((p.rate * p.rtt / 8.0).min(0.75 * 32.0 * 1232.0) / 43.0).clamp(128.0, 65_536.0) as usize
}

/// A way the devices reconcile: main's daemon, or this branch's.
#[derive(Clone, Copy)]
struct Variant {
    name: &'static str,
    method: Method,
    capped: bool,
    slow_pushes: bool,
    skip_held: bool,
    own_order: bool,
    adaptive: bool,
}

const MAIN: Variant = Variant {
    name: "main (drill-down)",
    method: Method::Drill,
    capped: true,
    slow_pushes: true,
    skip_held: false,
    own_order: false,
    adaptive: false,
};
const BRANCH: Variant = Variant {
    name: "D113 (riblt+push)",
    method: Method::RibltPush,
    capped: true,
    slow_pushes: false,
    skip_held: false,
    own_order: false,
    adaptive: false,
};

fn cfg(v: Variant, p: &Profile) -> Config {
    Config {
        method: v.method,
        want_window: 8,
        first_symbols: first_for(p),
        rtt_bytes: (p.rate * p.rtt).min(256.0 * 1024.0),
        kept: false,
        fetch_budget: 32 << 20,
        capped: v.capped,
        notices: true,
        skip_held: v.skip_held,
        own_order: v.own_order,
        adaptive: v.adaptive,
    }
}

/// Bytes of the entries a set holds that another does not.
fn bytes_of(ids: impl Iterator<Item = [u8; 32]>) -> u64 {
    ids.map(|i| size_small(&i) as u64).sum()
}

fn slow_source(base: u64, new: u64, fast: Profile, v: Variant) -> String {
    let label = [5u8; 32];
    let old: MemSet = (0..base).map(|n| id(0, n)).collect();
    let mut s_set = old.clone();
    s_set.extend_from((0..new).map(|n| id(1, n)));
    let new_bytes = bytes_of((0..new).map(|n| id(1, n)));
    let c = cfg(v, &fast);
    let mut nodes: Vec<Node> = (0..3)
        .map(|i| Node::new(i, label, c, old.clone(), size_small))
        .collect();
    let mut s = Node::new(3, label, cfg(v, &SLOW), s_set.clone(), size_small);
    if !v.slow_pushes {
        s = s.slow();
    }
    nodes.push(s);
    let links = vec![
        (0, 1, fast),
        (0, 2, fast),
        (1, 2, fast),
        (0, 3, SLOW),
        (1, 3, SLOW),
        (2, 3, SLOW),
    ];
    let sim =
        Sim::with_links(nodes, &links, s_set.len(), false, true, true, 11).with_window_growth();
    let all: Vec<PeerId> = (0..4).collect();
    let starts = all
        .iter()
        .map(|&n| (n, all.iter().copied().filter(|&m| m != n).collect()))
        .collect();
    let r = sim.run_starts(starts, ns(3600.0));
    format!(
        "slow-source,{},{},{},{},{:.3},{},{:.2},{},{},{}",
        v.name,
        base,
        new,
        fast.name,
        r.all_done.unwrap_or(f64::NAN),
        r.sent_objects[3],
        r.sent_objects[3] as f64 / new_bytes as f64,
        r.sent[3],
        r.pushed[3],
        r.dups.iter().take(3).sum::<u64>(),
    )
}

fn mixed(size: u64, v: Variant, with_slow: bool) -> String {
    let label = [6u8; 32];
    let set: MemSet = (0..size).map(|n| id(0, n)).collect();
    let fast = internet();
    let receiver = Node::new(0, label, cfg(v, &fast), MemSet::new(), size_small);
    let mut nodes = vec![
        receiver,
        Node::new(1, label, cfg(v, &fast), set.clone(), size_small),
    ];
    let mut links = vec![(0, 1, fast)];
    if with_slow {
        let mut slow = Node::new(2, label, cfg(v, &SLOW), set.clone(), size_small);
        if !v.slow_pushes {
            slow = slow.slow();
        }
        nodes.push(slow);
        links.push((0, 2, SLOW));
    }
    let n = nodes.len();
    let sim = Sim::with_links(nodes, &links, set.len(), false, true, true, 13).with_window_growth();
    let mut starts = vec![(0, (1..n).collect::<Vec<_>>())];
    for p in 1..n {
        starts.push((p, vec![0]));
    }
    let r = sim.run_starts(starts, ns(3600.0));
    format!(
        "mixed,{},{},{},{:.3},{},{}",
        v.name,
        size,
        if with_slow { "fast+slow" } else { "fast alone" },
        r.receiver_done.unwrap_or(f64::NAN),
        r.down
            .iter()
            .map(|x| x.to_string())
            .collect::<Vec<_>>()
            .join(";"),
        r.dup,
    )
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let scenario = arg(&args, "--scenario").unwrap_or_else(|| "slow-source".into());
    // This branch: D113 with the fetcher of `cardinald/src/exchange.rs`
    // (`Flow`): each device in its own order, small batches to a peer
    // until its answers show it is fast, held ids left out.
    let branch = Variant {
        name: "this branch",
        skip_held: true,
        own_order: true,
        adaptive: true,
        ..BRANCH
    };
    let variants = [
        MAIN,
        Variant {
            name: "D113, wants as on main",
            ..BRANCH
        },
        Variant {
            name: "D113, wants as on main, slow device pushes",
            slow_pushes: true,
            ..BRANCH
        },
        branch,
        Variant {
            name: "this branch, slow device pushes",
            slow_pushes: true,
            ..branch
        },
        Variant {
            name: "main with this branch's fetcher",
            skip_held: true,
            own_order: true,
            adaptive: true,
            ..MAIN
        },
    ];
    match scenario.as_str() {
        "slow-source" => {
            let base: u64 = arg(&args, "--base").map_or(10_000, |s| s.parse().unwrap());
            let news: Vec<u64> = arg(&args, "--new")
                .unwrap_or_else(|| "100,1000,10000".into())
                .split(',')
                .map(|s| s.parse().unwrap())
                .collect();
            let fast = match arg(&args, "--fast").as_deref() {
                Some("lan") => PROFILES[0],
                _ => internet(),
            };
            println!("scenario,variant,base,new,fast,all_done_s,slow_sent_object_bytes,copies,slow_sent_wire_bytes,slow_pushed,dups_at_peers");
            for &new in &news {
                for v in variants {
                    println!("{}", slow_source(base, new, fast, v));
                }
            }
        }
        "mixed" => {
            let size: u64 = arg(&args, "--size").map_or(20_000, |s| s.parse().unwrap());
            println!("scenario,variant,size,peers,receiver_done_s,down_bytes_per_peer,dup");
            let first = Variant {
                name: "D113, wants as on main",
                ..BRANCH
            };
            let first_uncapped = Variant {
                name: "D113, wants as on main, stripes uncapped",
                capped: false,
                ..BRANCH
            };
            let uncapped = Variant {
                name: "this branch, stripes uncapped",
                capped: false,
                ..branch
            };
            for v in [MAIN, first, first_uncapped, branch, uncapped] {
                println!("{}", mixed(size, v, false));
                println!("{}", mixed(size, v, true));
            }
        }
        _ => panic!("--scenario slow-source or mixed"),
    }
    let _ = SetStore::len(&MemSet::new());
}
