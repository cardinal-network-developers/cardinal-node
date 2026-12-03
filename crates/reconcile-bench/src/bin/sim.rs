//! Runs the reconcile simulation over a matrix of cases and writes CSV.
//!
//! ```text
//! sim [--links lan,internet,...] [--cases one-1,...] [--peers 1,3]
//!     [--methods drill,summary,riblt,riblt+push] [--objects small|big]
//!     [--window 1] [--first auto|N] [--no-cpu] [--threads 8] [--out f.csv]
//! ```

use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use cardinal_reconcile_bench::proto::{Config, Method, Node};
use cardinal_reconcile_bench::scenario::{case, size_big, size_small, union_len};
use cardinal_reconcile_bench::sim::{ns, Profile, Sim, PROFILES};

const HEADER: &str = "link,case,peers,objects,method,window,first_symbols,first_s,recv_done_s,all_done_s,rtts,up_bytes,down_bytes,up_obj,down_obj,down_per_peer,up_per_peer,cpu_recv_s,cpu_peers_s,dup,turns_r,turns_p,batches_r,batches_p,symbols_r,symbols_p,wants_r,wants_p,lost,events,wall_s";

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1).cloned())
}

fn list(args: &[String], name: &str, default: &str) -> Vec<String> {
    arg(args, name)
        .unwrap_or_else(|| default.to_string())
        .split(',')
        .map(str::to_string)
        .collect()
}

/// Symbols in a first batch: an eighth of a round trip at the link's rate,
/// but no more than three quarters of a fresh session's window (room for
/// headers), 128 to 65,536.
pub fn auto_first(p: &Profile) -> usize {
    ((p.rate * p.rtt / 8.0).min(0.75 * INITIAL_WINDOW) / 43.0).clamp(128.0, 65_536.0) as usize
}

/// The link's initial congestion window: what a fresh session can send in
/// its first round trip.
const INITIAL_WINDOW: f64 = 32.0 * 1232.0;

#[allow(clippy::too_many_arguments)]
fn one(
    p: Profile,
    case_name: &str,
    peers: usize,
    objects: &str,
    method: Method,
    window: usize,
    first: Option<usize>,
    cpu: bool,
    cc: bool,
    flow: bool,
    grow: bool,
    kept: bool,
    adaptive: bool,
) -> String {
    let wall = Instant::now();
    let c = case(case_name).expect("case");
    let target = union_len(&c);
    let size = if objects == "big" {
        size_big
    } else {
        size_small
    };
    let first = first.unwrap_or_else(|| auto_first(&p));
    let cfg = Config {
        method,
        want_window: window,
        first_symbols: first,
        rtt_bytes: (p.rate * p.rtt).min(256.0 * 1024.0),
        kept,
        fetch_budget: 32 << 20,
        capped: true,
        notices: false,
        skip_held: false,
        own_order: adaptive,
        adaptive,
    };
    let label = *blake3::hash(b"bench label").as_bytes();
    let mut nodes = vec![Node::new(0, label, cfg, c.receiver.clone(), size)];
    for j in 1..=peers {
        nodes.push(Node::new(j, label, cfg, c.peer.clone(), size));
    }
    let mut sim = Sim::new(nodes, p, target, cpu, cc, flow, 0x9e37_79b9_7f4a_7c15);
    if grow {
        sim = sim.with_window_growth();
    }
    let r = sim.run_all(ns(1e8));
    let f = |x: Option<f64>| x.map_or("".to_string(), |v| format!("{v:.6}"));
    let up: u64 = r.up.iter().sum();
    let down: u64 = r.down.iter().sum();
    let join = |v: &[u64]| {
        v.iter()
            .map(|x| x.to_string())
            .collect::<Vec<_>>()
            .join(";")
    };
    format!(
        "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{:.6},{},{},{},{},{},{},{},{},{},{},{},{},{:.2}",
        p.name,
        case_name,
        peers,
        objects,
        method.name(),
        window,
        first,
        f(r.first),
        f(r.receiver_done),
        f(r.all_done),
        r.all_done.map_or("".into(), |t| format!("{:.2}", t / p.rtt)),
        up,
        down,
        r.up_objects.iter().sum::<u64>(),
        r.down_objects.iter().sum::<u64>(),
        join(&r.down),
        join(&r.up),
        r.cpu[0],
        r.cpu[1..]
            .iter()
            .map(|x| format!("{x:.6}"))
            .collect::<Vec<_>>()
            .join(";"),
        r.dup,
        r.turns.0,
        r.turns.1,
        r.batches.0,
        r.batches.1,
        r.symbols.0,
        r.symbols.1,
        r.wants.0,
        r.wants.1,
        r.lost,
        r.events,
        wall.elapsed().as_secs_f64()
    )
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let links = list(&args, "--links", "lan,internet,mobile,moon,mars");
    let cases = list(
        &args,
        "--cases",
        "one-1,one-10,one-100,one-1000,one-10000,split-10,split-100,split-1000,split-10000,r1k,p1k,new",
    );
    let peers: Vec<usize> = list(&args, "--peers", "1,3")
        .iter()
        .map(|s| s.parse().unwrap())
        .collect();
    let methods: Vec<Method> = list(&args, "--methods", "drill,summary,riblt,riblt+push")
        .iter()
        .map(|s| Method::parse(s).expect("method"))
        .collect();
    let objects = arg(&args, "--objects").unwrap_or_else(|| "small".into());
    let windows: Vec<usize> = list(&args, "--window", "1")
        .iter()
        .map(|s| s.parse().unwrap())
        .collect();
    let firsts: Vec<Option<usize>> = list(&args, "--first", "auto")
        .iter()
        .map(|s| (s != "auto").then(|| s.parse().unwrap()))
        .collect();
    let cpu = !args.iter().any(|a| a == "--no-cpu");
    let cc = !args.iter().any(|a| a == "--no-cc");
    let flow = args.iter().any(|a| a == "--flow");
    let grow = args.iter().any(|a| a == "--flow-grow");
    let kept = args.iter().any(|a| a == "--kept");
    let adaptive = args.iter().any(|a| a == "--adaptive");
    let threads: usize = arg(&args, "--threads").map_or(4, |s| s.parse().unwrap());
    let out: Box<dyn Write + Send> = match arg(&args, "--out") {
        Some(path) => {
            let exists = std::path::Path::new(&path).exists();
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .unwrap();
            if !exists {
                writeln!(f, "{HEADER}").unwrap();
            }
            Box::new(f)
        }
        None => {
            println!("{HEADER}");
            Box::new(std::io::stdout())
        }
    };
    let mut jobs = Vec::new();
    for l in &links {
        let p = *PROFILES.iter().find(|p| p.name == l).expect("link");
        for c in &cases {
            for &k in &peers {
                for &m in &methods {
                    for &w in &windows {
                        for &fs in &firsts {
                            if fs.is_some() && !matches!(m, Method::Riblt | Method::RibltPush) {
                                continue;
                            }
                            jobs.push((p, c.clone(), k, m, w, fs));
                        }
                    }
                }
            }
        }
    }
    let jobs = Arc::new(Mutex::new(jobs.into_iter().rev().collect::<Vec<_>>()));
    let out = Arc::new(Mutex::new(out));
    let mut hs = Vec::new();
    for _ in 0..threads {
        let (jobs, out, objects) = (jobs.clone(), out.clone(), objects.clone());
        hs.push(std::thread::spawn(move || loop {
            let Some((p, c, k, m, w, fs)) = jobs.lock().unwrap().pop() else {
                return;
            };
            let row = one(
                p, &c, k, &objects, m, w, fs, cpu, cc, flow, grow, kept, adaptive,
            );
            let mut o = out.lock().unwrap();
            writeln!(o, "{row}").unwrap();
            o.flush().unwrap();
        }));
    }
    for h in hs {
        h.join().unwrap();
    }
}
