//! A discrete-event simulation of devices reconciling over links with a
//! round trip, a rate and random loss.
//!
//! What runs is the real sync code ([`crate::proto`] over
//! `cardinal-sync`): every message is encoded, and its exact length is what
//! the link carries. The link is modelled, not run:
//!
//! - each direction sends one unit at a time at its rate, round-robin over
//!   the streams that have something to send (as the link schedules
//!   streams of one priority); a unit is up to 16 packets, at most about a
//!   millisecond of the link;
//! - a packet carries up to `MAX_PLAINTEXT` (1168) bytes of frames: a
//!   stream frame header, then stream bytes; each packet costs the data
//!   header and tag (32 bytes) and, for the rate only, IPv4 and UDP (28);
//! - a lost packet is sent again a round trip (plus the 10 ms ack delay)
//!   after it was first sent, and a stream delivers in order, so what
//!   follows it on that stream waits;
//! - acknowledgements are counted, one of about 50 bytes per two packets,
//!   in the other direction, but take no time;
//! - congestion control, optionally: each direction's window starts at 32
//!   packets, as the link's does, and grows by what is acknowledged (slow
//!   start) until it covers the round trip, then stays: loss on a quiet
//!   link does not shrink it, as in the link's controller. Pacing and the
//!   background limit are not modelled;
//! - flow control, optionally: the link's fixed windows, 256 KiB of
//!   unread data per stream and 1 MiB per session, with credit coming back
//!   half a round trip after the data arrived.
//!
//! Each node handles one message at a time. The CPU time its handler takes
//! (measured) is added to the simulated clock, unless turned off.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, HashMap, VecDeque};
use std::time::Instant;

use cardinal_sync::SetStore;

use crate::proto::{Node, Out, PeerId, StreamId};

/// Nanoseconds.
pub type Ns = u64;

/// Seconds to nanoseconds.
pub fn ns(secs: f64) -> Ns {
    (secs * 1e9).round() as Ns
}

/// A link profile.
#[derive(Clone, Copy, Debug)]
pub struct Profile {
    /// Name.
    pub name: &'static str,
    /// Round trip, seconds.
    pub rtt: f64,
    /// Bytes per second, each way.
    pub rate: f64,
    /// Packet loss, 0 to 1.
    pub loss: f64,
}

/// The profiles of the matrix.
pub const PROFILES: [Profile; 5] = [
    Profile {
        name: "lan",
        rtt: 0.001,
        rate: 1e9 / 8.0,
        loss: 0.0,
    },
    Profile {
        name: "internet",
        rtt: 0.080,
        rate: 20e6 / 8.0,
        loss: 0.0,
    },
    Profile {
        name: "mobile",
        rtt: 0.300,
        rate: 2e6 / 8.0,
        loss: 0.01,
    },
    Profile {
        name: "moon",
        rtt: 2.6,
        rate: 1e6 / 8.0,
        loss: 0.0,
    },
    Profile {
        name: "mars",
        rtt: 1200.0,
        rate: 100e3 / 8.0,
        loss: 0.0,
    },
];

/// Plaintext per packet.
const PLAINTEXT: usize = 1168;
/// A stream frame's header, about: type, id, offset, length.
const FRAME_HEADER: usize = 14;
/// Stream bytes per packet.
const PAYLOAD: usize = PLAINTEXT - FRAME_HEADER;
/// Data header and tag.
const PACKET_OVERHEAD: usize = 32;
/// IPv4 and UDP, counted against the rate only.
const IP_UDP: usize = 28;
/// An acknowledgement packet, per two data packets.
const ACK: u64 = 50;

#[derive(Default)]
struct StreamQ {
    items: VecDeque<Item>,
}

struct Item {
    left: usize,
    out: Out,
}

/// What one unit carries: the items it completes, in order.
struct Unit {
    stream: StreamId,
    seq: u64,
    done: Vec<Out>,
    packets: u64,
    /// Wire bytes against the congestion window, stream bytes against
    /// flow control.
    cc_wire: u64,
    cc_bytes: u64,
}

/// The link's initial window: 32 packets.
const INITIAL_WINDOW: f64 = 32.0 * 1232.0;
/// The link's fixed flow-control windows.
const STREAM_WINDOW: u64 = 256 * 1024;
const SESSION_WINDOW: u64 = 1024 * 1024;
/// With windows that grow (branch `slow-links`): a window raised within
/// two round trips of its last raise doubles, up to 16 MiB a session, and
/// a device's sessions grow by 32 MiB at most together.
const MAX_SESSION_WINDOW: u64 = 16 << 20;
const WINDOW_BUDGET: u64 = 32 << 20;

/// A stream's receive window, as it grows.
#[derive(Clone, Copy)]
struct StreamWin {
    window: u64,
    since: u64,
    raised: Option<Ns>,
}

impl Default for StreamWin {
    fn default() -> Self {
        StreamWin {
            window: STREAM_WINDOW,
            since: 0,
            raised: None,
        }
    }
}

/// One direction of a link.
struct Dir {
    from: PeerId,
    to: PeerId,
    rate: f64,
    delay: Ns,
    rtt: Ns,
    loss: f64,
    busy: bool,
    rr: VecDeque<StreamId>,
    queues: HashMap<StreamId, StreamQ>,
    retx: VecDeque<Unit>,
    next_seq: HashMap<StreamId, u64>,
    /// Receiver side: next unit to deliver per stream, and what waits.
    deliver_seq: HashMap<StreamId, u64>,
    waiting: HashMap<StreamId, BTreeMap<u64, Vec<Out>>>,
    /// Counters.
    wire: u64,
    stream_bytes: u64,
    object_bytes: u64,
    packets: u64,
    lost: u64,
    acks: u64,
    cwnd: f64,
    ss_cap: f64,
    next_cut: Ns,
    in_flight: u64,
    stream_inflight: HashMap<StreamId, u64>,
    session_inflight: u64,
    /// The receiver's windows, as they grow.
    sess_window: u64,
    sess_since: u64,
    sess_raised: Option<Ns>,
    str_window: u64,
    streams_win: HashMap<StreamId, StreamWin>,
}

enum Ev {
    Credit {
        dir: usize,
        stream: StreamId,
        wire: u64,
        bytes: u64,
    },
    Free(usize),
    Arrive {
        dir: usize,
        unit: Unit,
    },
    Retx {
        dir: usize,
        unit: Unit,
    },
    Handle {
        node: PeerId,
        from: PeerId,
        out: Out,
    },
    Send {
        from: PeerId,
        outs: Vec<Out>,
    },
}

/// What a run measured.
#[derive(Clone, Debug, Default)]
pub struct Result {
    /// First object new to the receiver (node 0), seconds.
    pub first: Option<f64>,
    /// The receiver holds everything, seconds.
    pub receiver_done: Option<f64>,
    /// Every node holds everything, seconds.
    pub all_done: Option<f64>,
    /// Wire bytes from the receiver to each peer.
    pub up: Vec<u64>,
    /// Wire bytes from each peer to the receiver.
    pub down: Vec<u64>,
    /// Of those, stream bytes of objects messages.
    pub up_objects: Vec<u64>,
    /// Likewise.
    pub down_objects: Vec<u64>,
    /// CPU seconds of each node's handlers.
    pub cpu: Vec<f64>,
    /// Objects the receiver got twice.
    pub dup: u64,
    /// Counters of the receiver, and summed over peers.
    pub turns: (u64, u64),
    /// RIBLT batches, likewise.
    pub batches: (u64, u64),
    /// Symbols sent, likewise.
    pub symbols: (u64, u64),
    /// Want messages, likewise.
    pub wants: (u64, u64),
    /// Events handled.
    pub events: u64,
    /// Packets lost.
    pub lost: u64,
    /// Wire bytes each node sent, acknowledgements of what it received
    /// included.
    pub sent: Vec<u64>,
    /// Of those, stream bytes of objects messages.
    pub sent_objects: Vec<u64>,
    /// Objects each node pushed.
    pub pushed: Vec<u64>,
    /// Objects each node got twice.
    pub dups: Vec<u64>,
}

/// The simulation of node 0 (the receiver) with peers 1..n.
pub struct Sim {
    nodes: Vec<Node>,
    dirs: Vec<Dir>,
    dir_of: HashMap<(PeerId, PeerId), usize>,
    queue: BinaryHeap<Reverse<(Ns, u64)>>,
    events: HashMap<u64, Ev>,
    seq: u64,
    now: Ns,
    busy_until: Vec<Ns>,
    cpu: Vec<f64>,
    count_cpu: bool,
    cc: bool,
    flow: bool,
    grow: bool,
    grown: Vec<u64>,
    rng: u64,
    target: usize,
    res: Result,
}

impl Sim {
    /// Node 0 and peers `1..nodes.len()`, each linked to node 0 by
    /// `profile`. `target` is the size of the union.
    pub fn new(
        nodes: Vec<Node>,
        profile: Profile,
        target: usize,
        count_cpu: bool,
        cc: bool,
        flow: bool,
        seed: u64,
    ) -> Sim {
        let links: Vec<(PeerId, PeerId, Profile)> =
            (1..nodes.len()).map(|p| (0, p, profile)).collect();
        Sim::with_links(nodes, &links, target, count_cpu, cc, flow, seed)
    }

    /// Nodes linked as `links` says, each link with its own profile; each
    /// node is told what a round trip of each of its links is worth.
    pub fn with_links(
        mut nodes: Vec<Node>,
        links: &[(PeerId, PeerId, Profile)],
        target: usize,
        count_cpu: bool,
        cc: bool,
        flow: bool,
        seed: u64,
    ) -> Sim {
        let n = nodes.len();
        let mut dirs = Vec::new();
        let mut dir_of = HashMap::new();
        for &(x, y, profile) in links {
            let rtt_bytes = (profile.rate * profile.rtt).min(256.0 * 1024.0);
            nodes[x].link(y, rtt_bytes);
            nodes[y].link(x, rtt_bytes);
            nodes[x].link_rtt(y, profile.rtt);
            nodes[y].link_rtt(x, profile.rtt);
            for (a, b) in [(x, y), (y, x)] {
                dir_of.insert((a, b), dirs.len());
                dirs.push(Dir {
                    from: a,
                    to: b,
                    rate: profile.rate,
                    delay: ns(profile.rtt / 2.0),
                    rtt: ns(profile.rtt),
                    loss: profile.loss,
                    busy: false,
                    rr: VecDeque::new(),
                    queues: HashMap::new(),
                    retx: VecDeque::new(),
                    next_seq: HashMap::new(),
                    deliver_seq: HashMap::new(),
                    waiting: HashMap::new(),
                    wire: 0,
                    stream_bytes: 0,
                    object_bytes: 0,
                    packets: 0,
                    lost: 0,
                    acks: 0,
                    cwnd: INITIAL_WINDOW,
                    next_cut: 0,
                    ss_cap: profile.rate * profile.rtt * 1.25 + 16.0 * 1232.0,
                    in_flight: 0,
                    stream_inflight: HashMap::new(),
                    session_inflight: 0,
                    sess_window: SESSION_WINDOW,
                    sess_since: 0,
                    sess_raised: None,
                    str_window: STREAM_WINDOW,
                    streams_win: HashMap::new(),
                });
            }
        }
        Sim {
            busy_until: vec![0; n],
            cpu: vec![0.0; n],
            nodes,
            dirs,
            dir_of,
            queue: BinaryHeap::new(),
            events: HashMap::new(),
            seq: 0,
            now: 0,
            count_cpu,
            cc,
            flow,
            grow: false,
            grown: vec![0; n],
            rng: seed | 1,
            target,
            res: Result::default(),
        }
    }

    /// Flow-control windows that grow to the path, as on branch
    /// `slow-links`, in place of the fixed ones.
    pub fn with_window_growth(mut self) -> Sim {
        self.flow = true;
        self.grow = true;
        self
    }

    fn at(&mut self, t: Ns, ev: Ev) {
        self.seq += 1;
        self.queue.push(Reverse((t, self.seq)));
        self.events.insert(self.seq, ev);
    }

    fn random(&mut self) -> f64 {
        // xorshift64*
        let mut x = self.rng;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.rng = x;
        (x.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 11) as f64 / (1u64 << 53) as f64
    }

    /// Runs node 0's handler (or any node's) with its CPU time measured.
    fn run<F: FnOnce(&mut Node) -> Vec<Out>>(&mut self, node: PeerId, t: Ns, f: F) {
        let start = t.max(self.busy_until[node]);
        let c0 = Instant::now();
        self.nodes[node].now = start as f64 / 1e9;
        let outs = f(&mut self.nodes[node]);
        let dt = c0.elapsed().as_secs_f64();
        self.cpu[node] += dt;
        let end = if self.count_cpu {
            start + ns(dt)
        } else {
            start
        };
        self.busy_until[node] = end;
        self.check(end);
        if !outs.is_empty() {
            self.at(end, Ev::Send { from: node, outs });
        }
    }

    fn check(&mut self, t: Ns) {
        let secs = t as f64 / 1e9;
        if self.res.first.is_none() && self.nodes[0].c.new_objects > 0 {
            self.res.first = Some(secs);
        }
        if self.res.receiver_done.is_none() && self.nodes[0].set.len() >= self.target {
            self.res.receiver_done = Some(secs);
        }
        if self.res.all_done.is_none() && self.nodes.iter().all(|n| n.set.len() >= self.target) {
            self.res.all_done = Some(secs);
        }
    }

    fn enqueue(&mut self, from: PeerId, out: Out) {
        let d = self.dir_of[&(from, out.to)];
        let dir = &mut self.dirs[d];
        let st = out.stream;
        let q = dir.queues.entry(st).or_default();
        if q.items.is_empty() {
            dir.rr.push_back(st);
        }
        q.items.push_back(Item { left: out.len, out });
        if !dir.busy {
            dir.busy = true;
            let now = self.now;
            self.at(now, Ev::Free(d));
        }
    }

    /// The link is free: send the next unit.
    fn free(&mut self, d: usize) {
        let now = self.now;
        let dir = &mut self.dirs[d];
        let cap_packets = ((dir.rate * 0.001 / 1200.0).floor() as u64).clamp(1, 16);
        if let Some(mut unit) = dir.retx.pop_front() {
            let bytes = unit.packets as usize * (PLAINTEXT + PACKET_OVERHEAD);
            let t = bytes as f64 + (unit.packets as usize * IP_UDP) as f64;
            let end = now + ns(t / dir.rate);
            dir.wire += bytes as u64;
            dir.packets += unit.packets;
            let mut lost = 0;
            let (p, delay, rtt) = (dir.loss, dir.delay, dir.rtt);
            for _ in 0..unit.packets {
                if p > 0.0 && self.random() < p {
                    lost += 1;
                }
            }
            if lost > 0 {
                self.dirs[d].lost += lost;
                self.on_loss(d);
                self.on_loss(d);
                unit.packets = lost;
                self.at(end + rtt + ns(0.010), Ev::Retx { dir: d, unit });
            } else {
                self.credit_at(d, end + delay + delay, &unit);
                self.at(end + delay, Ev::Arrive { dir: d, unit });
            }
            self.at(end, Ev::Free(d));
            return;
        }
        // A stream with flow-control credit, round-robin.
        let flow = self.flow;
        let mut chosen = None;
        for _ in 0..dir.rr.len() {
            let st = dir.rr.pop_front().unwrap();
            let used = dir.stream_inflight.get(&st).copied().unwrap_or(0);
            let sw = dir.streams_win.get(&st).map_or(STREAM_WINDOW, |w| w.window);
            if flow && (used >= sw || dir.session_inflight >= dir.sess_window) {
                dir.rr.push_back(st);
                continue;
            }
            chosen = Some(st);
            break;
        }
        let Some(st) = chosen else {
            dir.busy = false;
            return;
        };
        let mut room = cap_packets as usize * PAYLOAD;
        if self.cc && dir.in_flight > 0 && dir.in_flight as f64 + (room + 16 * 46) as f64 > dir.cwnd
        {
            // Only what the window has room for, a packet at least.
            let free = (dir.cwnd - dir.in_flight as f64).max(0.0) as usize;
            if free < 1232 {
                dir.rr.push_front(st);
                dir.busy = false;
                return;
            }
            room = (free / 1232).max(1) * PAYLOAD;
        }
        if flow {
            let used = dir.stream_inflight.get(&st).copied().unwrap_or(0);
            let sw = dir.streams_win.get(&st).map_or(STREAM_WINDOW, |w| w.window);
            room = room
                .min(sw.saturating_sub(used) as usize)
                .min(dir.sess_window.saturating_sub(dir.session_inflight) as usize)
                .max(1);
        }
        let q = dir.queues.get_mut(&st).unwrap();
        let mut bytes = 0usize;
        let mut obj = 0usize;
        let mut done = Vec::new();
        while room > 0 {
            let Some(item) = q.items.front_mut() else {
                break;
            };
            let take = item.left.min(room);
            item.left -= take;
            room -= take;
            bytes += take;
            if item.out.objects {
                obj += take;
            }
            if item.left == 0 {
                done.push(q.items.pop_front().unwrap().out);
            } else {
                break;
            }
        }
        if !q.items.is_empty() {
            dir.rr.push_back(st);
        } else {
            dir.queues.remove(&st);
        }
        let packets = bytes.div_ceil(PAYLOAD).max(1) as u64;
        let wire = bytes + packets as usize * (FRAME_HEADER + PACKET_OVERHEAD);
        let t = (wire + packets as usize * IP_UDP) as f64;
        let end = now + ns(t / dir.rate);
        dir.wire += wire as u64;
        dir.stream_bytes += bytes as u64;
        dir.object_bytes += obj as u64;
        dir.packets += packets;
        dir.acks += packets;
        dir.in_flight += wire as u64;
        *dir.stream_inflight.entry(st).or_default() += bytes as u64;
        dir.session_inflight += bytes as u64;
        let seq = {
            let s = dir.next_seq.entry(st).or_default();
            *s += 1;
            *s - 1
        };
        let (p, delay, rtt) = (dir.loss, dir.delay, dir.rtt);
        let mut lost = 0;
        for _ in 0..packets {
            if p > 0.0 && self.random() < p {
                lost += 1;
            }
        }
        let unit = Unit {
            stream: st,
            seq,
            done,
            packets: lost,
            cc_wire: wire as u64,
            cc_bytes: bytes as u64,
        };
        if lost > 0 {
            self.dirs[d].lost += lost;
            self.on_loss(d);
            self.at(end + rtt + ns(0.010), Ev::Retx { dir: d, unit });
        } else {
            self.credit_at(d, end + delay + delay, &unit);
            self.at(end + delay, Ev::Arrive { dir: d, unit });
        }
        self.at(end, Ev::Free(d));
    }

    /// A loss, as the link's controller takes one on a quiet path: the
    /// background window to 0.8, once a round trip, and slow start ends.
    fn on_loss(&mut self, d: usize) {
        let now = self.now;
        let dir = &mut self.dirs[d];
        if !self.cc || now < dir.next_cut {
            return;
        }
        dir.cwnd = (dir.cwnd * 0.8).max(4.0 * 1232.0);
        dir.ss_cap = 0.0;
        dir.next_cut = now + dir.rtt;
    }

    fn credit_at(&mut self, d: usize, t: Ns, unit: &Unit) {
        self.at(
            t,
            Ev::Credit {
                dir: d,
                stream: unit.stream,
                wire: unit.cc_wire,
                bytes: unit.cc_bytes,
            },
        );
    }

    fn credit(&mut self, d: usize, stream: StreamId, wire: u64, bytes: u64) {
        let dir = &mut self.dirs[d];
        dir.in_flight -= wire;
        if dir.cwnd < dir.ss_cap {
            // Slow start.
            dir.cwnd = (dir.cwnd + wire as f64).min(dir.ss_cap);
        } else if dir.cwnd < dir.rate * dir.rtt as f64 / 1e9 * 1.25 + 16.0 * 1232.0 {
            // After a loss: a packet and a sixteenth more per round trip,
            // as the link's `growth` with no queue.
            dir.cwnd += wire as f64 / dir.cwnd * (1232.0 + dir.cwnd / 16.0);
        }
        if let Some(u) = dir.stream_inflight.get_mut(&stream) {
            *u -= bytes;
            if *u == 0 {
                dir.stream_inflight.remove(&stream);
            }
        }
        dir.session_inflight -= bytes;
        if self.grow {
            // The receiver read `bytes`; its windows are raised at half,
            // and doubled first when the last raise was under two round
            // trips ago.
            let (now, rtt) = (self.now, dir.rtt);
            let lately = |r: Option<Ns>| r.is_some_and(|r| now - r < 2 * rtt);
            dir.sess_since += bytes;
            if dir.sess_since >= dir.sess_window / 2 {
                if lately(dir.sess_raised) {
                    let want = (dir.sess_window * 2).min(MAX_SESSION_WINDOW) - dir.sess_window;
                    let got = want.min(WINDOW_BUDGET - self.grown[dir.to]);
                    self.grown[dir.to] += got;
                    dir.sess_window += got;
                }
                dir.sess_raised = Some(now);
                dir.sess_since = 0;
            }
            let w = dir.streams_win.entry(stream).or_default();
            w.since += bytes;
            if w.since >= w.window / 2 {
                if lately(w.raised) && dir.str_window < dir.sess_window {
                    dir.str_window = (dir.str_window * 2).min(dir.sess_window);
                }
                w.raised = Some(now);
                w.window = dir.str_window;
                w.since = 0;
            }
        }
        if !dir.busy && (!dir.rr.is_empty() || !dir.retx.is_empty()) {
            dir.busy = true;
            self.free(d);
        }
    }

    fn arrive(&mut self, d: usize, unit: Unit) {
        let dir = &mut self.dirs[d];
        let w = dir.waiting.entry(unit.stream).or_default();
        w.insert(unit.seq, unit.done);
        let next = dir.deliver_seq.entry(unit.stream).or_default();
        let mut ready = Vec::new();
        while let Some(outs) = w.remove(next) {
            ready.extend(outs);
            *next += 1;
        }
        let (from, to) = (dir.from, dir.to);
        let now = self.now;
        for out in ready {
            self.at(
                now,
                Ev::Handle {
                    node: to,
                    from,
                    out,
                },
            );
        }
    }

    /// Starts node 0's reconciliation with every peer and runs to the end.
    pub fn run_all(self, limit: Ns) -> Result {
        let peers: Vec<PeerId> = (1..self.nodes.len()).collect();
        self.run_starts(vec![(0, peers)], limit)
    }

    /// Starts each node's reconciliation with the peers given beside it,
    /// all at once, and runs to the end.
    pub fn run_starts(mut self, starts: Vec<(PeerId, Vec<PeerId>)>, limit: Ns) -> Result {
        for (node, peers) in starts {
            self.run(node, 0, |n| n.start(&peers));
        }
        while let Some(Reverse((t, seq))) = self.queue.pop() {
            if t > limit {
                break;
            }
            self.now = t;
            self.res.events += 1;
            let ev = self.events.remove(&seq).unwrap();
            match ev {
                Ev::Free(d) => self.free(d),
                Ev::Credit {
                    dir,
                    stream,
                    wire,
                    bytes,
                } => self.credit(dir, stream, wire, bytes),
                Ev::Arrive { dir, unit } => self.arrive(dir, unit),
                Ev::Retx { dir, unit } => {
                    self.dirs[dir].retx.push_back(unit);
                    if !self.dirs[dir].busy {
                        self.dirs[dir].busy = true;
                        self.free(dir);
                    }
                }
                Ev::Handle { node, from, out } => {
                    let st = out.stream;
                    self.run(node, t, |n| n.on_message(from, st, &out.payload));
                }
                Ev::Send { from, outs } => {
                    for o in outs {
                        self.enqueue(from, o);
                    }
                }
            }
        }
        let n = self.nodes.len();
        for p in 1..n {
            let (Some(&u), Some(&d)) = (self.dir_of.get(&(0, p)), self.dir_of.get(&(p, 0))) else {
                continue;
            };
            let up = &self.dirs[u];
            let down = &self.dirs[d];
            // Acks for what one side sent travel the other way.
            self.res.up.push(up.wire + down.acks / 2 * ACK);
            self.res.down.push(down.wire + up.acks / 2 * ACK);
            self.res.up_objects.push(up.object_bytes);
            self.res.down_objects.push(down.object_bytes);
            self.res.lost += up.lost + down.lost;
        }
        self.res.sent = vec![0; n];
        self.res.sent_objects = vec![0; n];
        for dir in &self.dirs {
            let back = &self.dirs[self.dir_of[&(dir.to, dir.from)]];
            self.res.sent[dir.from] += dir.wire + back.acks / 2 * ACK;
            self.res.sent_objects[dir.from] += dir.object_bytes;
        }
        self.res.pushed = self.nodes.iter().map(|x| x.c.pushed).collect();
        self.res.dups = self.nodes.iter().map(|x| x.c.dup_objects).collect();
        self.res.cpu = self.cpu.clone();
        let r = &self.nodes[0].c;
        self.res.dup = r.dup_objects;
        let sum = |f: fn(&crate::proto::Counters) -> u64| -> u64 {
            self.nodes[1..].iter().map(|x| f(&x.c)).sum()
        };
        self.res.turns = (r.turns, sum(|c| c.turns));
        self.res.batches = (r.batches, sum(|c| c.batches));
        self.res.symbols = (r.symbols, sum(|c| c.symbols));
        self.res.wants = (r.wants, sum(|c| c.wants));
        self.res
    }
}
