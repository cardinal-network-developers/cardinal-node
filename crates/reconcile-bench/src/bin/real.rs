//! Runs one case of the reconcile measurements over real link sessions:
//! the same devices ([`proto`]) as the simulation, but each message goes
//! through `cardinal-link` (handshake done beforehand, streams, packets,
//! encryption, acknowledgements, congestion control, flow control) over
//! UDP on localhost, through an emulated bottleneck with the profile's
//! rate, round trip and loss (as `crates/link/tests/udp_path.rs` does it).
//! Prints the same CSV columns as `sim`, to check the simulation by.
//!
//! ```text
//! real --link internet --case one-100 --peers 1 --method drill
//! ```

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use cardinal_crypto::{HybridKeyPair, SigningKey};
use cardinal_encoding::write_varint;
use cardinal_link::{
    Bind, CarrierKind, Endpoint, EndpointConfig, LocalIdentity, MemoryDirectory, Priority, Service,
    Session, Stream, Target,
};
use cardinal_reconcile_bench::proto::{
    object_bytes, Config, Method, Node, Out, Payload, PeerId, StreamId,
};
use cardinal_reconcile_bench::scenario::{case, size_big, size_small, union_len};
use cardinal_reconcile_bench::sim::{Profile, PROFILES};
use cardinal_sync::{Id, Message, SetStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Mutex};

#[derive(Clone, Copy)]
struct Link {
    rate: f64,
    rtt: Duration,
    queue: usize,
    lose_one_in: u64,
}

type Queue = VecDeque<(Instant, Vec<u8>)>;

/// One direction of the bottleneck (from `crates/link/tests/udp_path.rs`).
async fn pipe(
    from: Arc<UdpSocket>,
    out: Arc<UdpSocket>,
    to: Arc<Mutex<Option<SocketAddr>>>,
    link: Link,
    learn: Option<Arc<Mutex<Option<SocketAddr>>>>,
    dropped: Arc<AtomicU64>,
) {
    let queue: Arc<Mutex<Queue>> = Default::default();
    let q = queue.clone();
    tokio::spawn(async move {
        loop {
            let next = q.lock().await.front().map(|(t, _)| *t);
            let Some(t) = next else {
                tokio::time::sleep(Duration::from_micros(200)).await;
                continue;
            };
            tokio::time::sleep_until(t.into()).await;
            let due = Instant::now();
            let mut q = q.lock().await;
            while q.front().is_some_and(|(t, _)| *t <= due) {
                let (_, p) = q.pop_front().unwrap();
                if let Some(a) = *to.lock().await {
                    let _ = out.try_send_to(&p, a);
                }
            }
        }
    });
    let mut free_at = Instant::now();
    let mut seen = 0u64;
    let mut buf = vec![0u8; 2048];
    loop {
        let (n, src) = from.recv_from(&mut buf).await.unwrap();
        if let Some(l) = &learn {
            *l.lock().await = Some(src);
        }
        seen += 1;
        let now = Instant::now();
        let backlog = free_at.saturating_duration_since(now);
        let queued = (backlog.as_secs_f64() * link.rate) as usize;
        let random = link.lose_one_in != 0 && seen % link.lose_one_in == 0;
        if queued + n > link.queue || random {
            dropped.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        free_at = free_at.max(now) + Duration::from_secs_f64((n + 28) as f64 / link.rate);
        queue
            .lock()
            .await
            .push_back((free_at + link.rtt / 2, buf[..n].to_vec()));
    }
}

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1).cloned())
}

enum Ev {
    Register(StreamId, mpsc::UnboundedSender<Out>),
    Msg(PeerId, StreamId, Payload),
    Fin(PeerId, StreamId),
}

async fn write_loop(
    mut w: WriteHalf<Stream>,
    mut rx: mpsc::UnboundedReceiver<Out>,
    label: [u8; 32],
    size: fn(&Id) -> usize,
) {
    while let Some(o) = rx.recv().await {
        let body = match o.payload {
            Payload::Raw(b) => b,
            Payload::Objects(ids) => Message::Objects {
                label,
                objects: ids.iter().map(|i| object_bytes(i, size(i))).collect(),
            }
            .encode(),
            Payload::Fin => {
                let _ = w.shutdown().await;
                return;
            }
        };
        let mut buf = Vec::with_capacity(body.len() + 10);
        write_varint(body.len() as u64, &mut buf);
        buf.extend_from_slice(&body);
        if w.write_all(&buf).await.is_err() {
            return;
        }
    }
}

async fn read_loop(
    mut r: ReadHalf<Stream>,
    from: PeerId,
    stream: StreamId,
    tx: std::sync::mpsc::Sender<Ev>,
) {
    loop {
        let mut len: u64 = 0;
        let mut shift = 0;
        let mut first = true;
        loop {
            let mut b = [0u8; 1];
            match r.read(&mut b).await {
                Ok(1) => {}
                _ => {
                    if first {
                        let _ = tx.send(Ev::Fin(from, stream));
                    }
                    return;
                }
            }
            first = false;
            len |= u64::from(b[0] & 0x7f) << shift;
            shift += 7;
            if b[0] & 0x80 == 0 {
                break;
            }
        }
        let mut body = vec![0u8; len as usize];
        if r.read_exact(&mut body).await.is_err() {
            return;
        }
        let payload = match Message::decode(&body) {
            Ok(Message::Objects { objects, .. }) => Payload::Objects(
                objects
                    .iter()
                    .map(|o| o[..32].try_into().unwrap())
                    .collect(),
            ),
            _ => Payload::Raw(body),
        };
        if tx.send(Ev::Msg(from, stream, payload)).is_err() {
            return;
        }
    }
}

struct Shared {
    lens: Vec<AtomicUsize>,
    first_ns: AtomicU64,
    cpu_ns: Vec<AtomicU64>,
    t0: Instant,
}

/// Drives one node on its own thread.
#[allow(clippy::too_many_arguments)]
fn drive(
    mut node: Node,
    peers: Vec<PeerId>,
    sessions: HashMap<PeerId, Session>,
    inbox: std::sync::mpsc::Receiver<Ev>,
    tx: std::sync::mpsc::Sender<Ev>,
    rt: tokio::runtime::Handle,
    shared: Arc<Shared>,
    label: [u8; 32],
    size: fn(&Id) -> usize,
    start: bool,
) {
    let me = node.me;
    let mut writers: HashMap<StreamId, mpsc::UnboundedSender<Out>> = HashMap::new();
    let dispatch = |outs: Vec<Out>, writers: &mut HashMap<StreamId, mpsc::UnboundedSender<Out>>| {
        for o in outs {
            let st = o.stream;
            let w = writers.entry(st).or_insert_with(|| {
                let s = &sessions[&o.to];
                let stream = s
                    .open_stream(Service::SYNC, Priority::Background)
                    .expect("open stream");
                let (r, w) = tokio::io::split(stream);
                let (wtx, wrx) = mpsc::unbounded_channel();
                rt.spawn(write_loop(w, wrx, label, size));
                rt.spawn(read_loop(r, o.to, st, tx.clone()));
                wtx
            });
            let _ = w.send(o);
        }
    };
    let record = |node: &Node, dt: Duration| {
        shared.lens[me].store(node.set.len(), Ordering::Release);
        shared.cpu_ns[me].fetch_add(dt.as_nanos() as u64, Ordering::Relaxed);
        if me == 0 && node.c.new_objects > 0 {
            let t = shared.t0.elapsed().as_nanos() as u64;
            let _ = shared
                .first_ns
                .compare_exchange(0, t, Ordering::AcqRel, Ordering::Acquire);
        }
    };
    if start {
        let c = Instant::now();
        let outs = node.start(&peers);
        record(&node, c.elapsed());
        dispatch(outs, &mut writers);
    }
    let trace = std::env::var("TRACE").is_ok();
    while let Ok(ev) = inbox.recv() {
        let c = Instant::now();
        if trace {
            let what = match &ev {
                Ev::Register(st, _) => format!("register {st:x}"),
                Ev::Msg(f, st, Payload::Raw(b)) => format!(
                    "from {f} {st:x} raw op {} {} bytes",
                    b.get(3).copied().unwrap_or(0),
                    b.len()
                ),
                Ev::Msg(f, st, Payload::Objects(ids)) => {
                    format!("from {f} {st:x} {} objects", ids.len())
                }
                Ev::Msg(f, st, Payload::Fin) | Ev::Fin(f, st) => format!("from {f} {st:x} fin"),
            };
            eprintln!(
                "{:9.3} ms node {me}: {what}",
                shared.t0.elapsed().as_secs_f64() * 1e3
            );
        }
        let outs = match ev {
            Ev::Register(st, w) => {
                writers.insert(st, w);
                continue;
            }
            Ev::Msg(from, st, p) => node.on_message(from, st, &p),
            Ev::Fin(from, st) => node.on_fin(from, st),
        };
        record(&node, c.elapsed());
        dispatch(outs, &mut writers);
    }
}

async fn accept_loop(
    s: Session,
    peer: PeerId,
    tx: std::sync::mpsc::Sender<Ev>,
    label: [u8; 32],
    size: fn(&Id) -> usize,
) {
    while let Some(stream) = s.accept_stream().await {
        let st: StreamId = (1 << 63) | ((peer as u64) << 32) | stream.id();
        let (r, w) = tokio::io::split(stream);
        let (wtx, wrx) = mpsc::unbounded_channel();
        if tx.send(Ev::Register(st, wtx)).is_err() {
            return;
        }
        tokio::spawn(write_loop(w, wrx, label, size));
        tokio::spawn(read_loop(r, peer, st, tx.clone()));
    }
}

#[tokio::main(flavor = "multi_thread", worker_threads = 6)]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let p: Profile = *PROFILES
        .iter()
        .find(|p| Some(p.name.to_string()) == arg(&args, "--link"))
        .expect("--link");
    let case_name = arg(&args, "--case").expect("--case");
    let peers: usize = arg(&args, "--peers").map_or(1, |s| s.parse().unwrap());
    let method = Method::parse(&arg(&args, "--method").expect("--method")).expect("method");
    let objects = arg(&args, "--objects").unwrap_or_else(|| "small".into());
    let window: usize = arg(&args, "--window").map_or(1, |s| s.parse().unwrap());
    let limit: f64 = arg(&args, "--timeout").map_or(600.0, |s| s.parse().unwrap());
    let size: fn(&Id) -> usize = if objects == "big" {
        size_big
    } else {
        size_small
    };
    let c = case(&case_name).expect("case");
    let target = union_len(&c);
    let first =
        ((p.rate * p.rtt / 8.0).min(0.75 * 32.0 * 1232.0) / 43.0).clamp(128.0, 65_536.0) as usize;
    let cfg = Config {
        method,
        want_window: window,
        first_symbols: first,
        rtt_bytes: (p.rate * p.rtt).min(256.0 * 1024.0),
        kept: args.iter().any(|a| a == "--kept"),
        fetch_budget: 32 << 20,
        capped: true,
        notices: false,
        skip_held: false,
        own_order: false,
        adaptive: false,
    };
    let label = *blake3::hash(b"bench label").as_bytes();
    let link = Link {
        rate: p.rate,
        rtt: Duration::from_secs_f64(p.rtt),
        queue: ((p.rate * p.rtt) as usize).max(2 << 20),
        lose_one_in: if p.loss > 0.0 {
            (1.0 / p.loss) as u64
        } else {
            0
        },
    };

    // Endpoints and sessions: node 0 to each peer, each through its own
    // bottleneck.
    let dir = MemoryDirectory::new();
    let device = |n: u8| {
        let key = Arc::new(HybridKeyPair::from_seed(&[n; 32]));
        let id = LocalIdentity {
            identity: [0xaa; 32],
            signing_key: Arc::new(SigningKey::from_seed(&[n; 32])),
        };
        dir.add_device(
            id.identity,
            id.signing_key.public_key(),
            key.public_key().clone(),
        );
        (key, id)
    };
    let mut keys = Vec::new();
    for n in 0..=peers {
        keys.push(device(n as u8 + 1));
    }
    let mut eps = Vec::new();
    for (key, id) in &keys {
        let mut cfgk = EndpointConfig::new(key.clone(), dir.clone());
        cfgk.identity = Some(id.clone());
        let ep = Endpoint::bind(
            cfgk,
            Bind {
                udp: Some("127.0.0.1:0".parse().unwrap()),
                tcp: None,
            },
        )
        .await
        .unwrap();
        eps.push(ep);
    }
    let dropped: Arc<AtomicU64> = Default::default();
    let mut from_r: HashMap<PeerId, Session> = HashMap::new();
    let mut to_r: Vec<Session> = Vec::new();
    for j in 1..=peers {
        let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let back = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let client: Arc<Mutex<Option<SocketAddr>>> = Default::default();
        let server = Arc::new(Mutex::new(eps[j].udp_addr()));
        tokio::spawn(pipe(
            front.clone(),
            back.clone(),
            server,
            link,
            Some(client.clone()),
            dropped.clone(),
        ));
        tokio::spawn(pipe(
            back,
            front.clone(),
            client,
            link,
            None,
            dropped.clone(),
        ));
        let target = Target::new(
            front.local_addr().unwrap(),
            CarrierKind::Udp,
            keys[j].0.public_key(),
        );
        let (a, b) = tokio::join!(eps[0].connect(target), eps[j].accept());
        from_r.insert(j, a.unwrap());
        to_r.push(b.unwrap());
    }
    let sent0: Vec<u64> = (1..=peers).map(|j| from_r[&j].stats().bytes_sent).collect();
    let sentj: Vec<u64> = to_r.iter().map(|s| s.stats().bytes_sent).collect();

    // The devices first, kept symbols and all: a device has them from
    // before; the clock starts after.
    let mut nodes: Vec<Node> = (0..=peers)
        .map(|n| {
            let set = if n == 0 {
                c.receiver.clone()
            } else {
                c.peer.clone()
            };
            Node::new(n, label, cfg, set, size)
        })
        .collect();
    let shared = Arc::new(Shared {
        lens: (0..=peers).map(|_| AtomicUsize::new(0)).collect(),
        first_ns: AtomicU64::new(0),
        cpu_ns: (0..=peers).map(|_| AtomicU64::new(0)).collect(),
        t0: Instant::now(),
    });
    let rt = tokio::runtime::Handle::current();
    let mut threads = Vec::new();
    for n in 0..=peers {
        let node = nodes.remove(0);
        shared.lens[n].store(node.set.len(), Ordering::Release);
        let (tx, rx) = std::sync::mpsc::channel();
        let sessions: HashMap<PeerId, Session> = if n == 0 {
            from_r.clone()
        } else {
            [(0, to_r[n - 1].clone())].into_iter().collect()
        };
        for (&peer, s) in &sessions {
            tokio::spawn(accept_loop(s.clone(), peer, tx.clone(), label, size));
        }
        let (rt, shared) = (rt.clone(), shared.clone());
        let peers_of: Vec<PeerId> = if n == 0 {
            (1..=peers).collect()
        } else {
            vec![0]
        };
        threads.push(std::thread::spawn(move || {
            drive(
                node,
                peers_of,
                sessions,
                rx,
                tx,
                rt,
                shared,
                label,
                size,
                n == 0,
            )
        }));
    }
    // Wait for everyone to hold everything.
    let t0 = shared.t0;
    let mut recv_done = None;
    let mut all_done = None;
    while t0.elapsed().as_secs_f64() < limit {
        let l: Vec<usize> = shared
            .lens
            .iter()
            .map(|a| a.load(Ordering::Acquire))
            .collect();
        if recv_done.is_none() && l[0] >= target {
            recv_done = Some(t0.elapsed().as_secs_f64());
        }
        if l.iter().all(|x| *x >= target) {
            all_done = Some(t0.elapsed().as_secs_f64());
            break;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    // Let the protocol's last messages go out before counting.
    tokio::time::sleep(Duration::from_secs_f64((p.rtt * 4.0).max(0.2))).await;
    let up: Vec<u64> = (1..=peers)
        .map(|j| from_r[&j].stats().bytes_sent - sent0[j - 1])
        .collect();
    let down: Vec<u64> = to_r
        .iter()
        .zip(&sentj)
        .map(|(s, b)| s.stats().bytes_sent - b)
        .collect();
    let first_ns = shared.first_ns.load(Ordering::Acquire);
    let f = |x: Option<f64>| x.map_or("".to_string(), |v| format!("{v:.6}"));
    let join = |v: &[u64]| v.iter().map(u64::to_string).collect::<Vec<_>>().join(";");
    let cpu: Vec<f64> = shared
        .cpu_ns
        .iter()
        .map(|a| a.load(Ordering::Relaxed) as f64 / 1e9)
        .collect();
    println!(
        "real,{},{},{},{},{},{},{},{},{},{},{},{},{},{:.6},{},{}",
        p.name,
        case_name,
        peers,
        objects,
        method.name(),
        window,
        f((first_ns > 0).then(|| first_ns as f64 / 1e9)),
        f(recv_done),
        f(all_done),
        up.iter().sum::<u64>(),
        down.iter().sum::<u64>(),
        join(&down),
        join(&up),
        cpu[0],
        cpu[1..]
            .iter()
            .map(|x| format!("{x:.6}"))
            .collect::<Vec<_>>()
            .join(";"),
        dropped.load(Ordering::Relaxed)
    );
    std::process::exit(0);
}
