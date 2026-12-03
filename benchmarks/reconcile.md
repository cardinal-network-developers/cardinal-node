# Reconciling sets: drill-down, summary, rateless IBLT

Measured 2026-12-03 on branch `iblt` (from `main` e7d7b43, 0.1.29). An
experiment, not a spec change: nothing in the daemon uses what is added here.

The question: should rateless invertible Bloom lookup tables (RIBLT; Yang,
Gilad, Alizadeh, "Practical Rateless Set Reconciliation", SIGCOMM 2024)
replace the drill-down and the summary (`core/spec/sync.md`), on fast and slow
links, with sets close in size or wildly different, few changes or many, and
with wants still spread over several peers?

## The answer in short

- **RIBLT with object push wins wherever a round trip costs more than its
  coding (about 30 ms a side for 100k ids)**, so on every link here but the
  LAN: it finds any difference in one round trip, and the
  side that decodes pushes what the other lacks, so the receiver's first new
  object comes after one round trip. Internet, one id missing of 100k: 153 ms
  against 324 ms (drill-down) and 626 ms (summary). Mars: 20 min against 80
  (drill-down) and 101 min (summary, which the daemon uses there). Its own traffic is 5 to 16 times less than the drill-down's
  from 100 differences up.
- **It keeps wants spread, and does better than spreading wants**: each
  peer pushes one stripe of what the receiver lacks (the first byte of the id
  modulo the number of peers). A new device with three peers on the internet:
  17 s, against 29 s for the drill-down and 50 s for the summary, which sends
  everything three times.
- **RIBLT without push gains little where the difference is large**: what it
  learns still comes by `want`, one batch of 256 in flight per peer, as the
  drill-down's does. That fetcher, not the reconciliation, is the largest cost
  this measurement found on long links: a new device on Mars takes 5.6 days
  by wants and 5.7 hours by push.
- **Where RIBLT loses**:
  - CPU. Coding 100k ids into symbols from scratch costs about 30 ms a side on
    an i9-13900K (and 200 ms on a laptop i7-8650U). On a LAN that is most of
    the time: one id missing takes 9.5 ms by drill-down and 63 ms by RIBLT.
    With symbols kept from one reconciliation to the next (possible: the
    checks are keyed with the label), RIBLT takes 1.1 ms there.
  - A single missing id costs 11–31 KB of symbols (the first batch is sized
    to the link, not the difference) against 5 KB for the drill-down.
  - "I hold nothing", answered with a list as asked, delays the first object
    by the list: 1.8 s on the internet, 22 s on mobile, against 0.3 s and
    2.6 s for the drill-down. With push it does not arise.
  - The summary is as fast where everything differs on one peer (a new
    device, 10k missing): both are bound by the link.
- **Checked on the real link** (cardinal-link sessions over UDP through an
  emulated bottleneck, the same reconciling code): on the internet profile the
  real runs took 1.04 to 1.48 times the simulated time (median 1.17) and the
  bytes agreed within 2%; the order of the methods was the same in all 28
  cells. The simulation is optimistic mainly for long bulk transfers, which
  the real link's background limit slows. On the LAN profile the emulator on
  localhost, not the link, was the bottleneck, so LAN is checked for bytes
  only ([Validation](#validation)).

**Recommendation**, for the owner to weigh: a RIBLT op beside the two, used
on every link, with push from whichever side learns the difference, striped
over the peers being reconciled with; the drill-down kept as the fallback for
devices that do not know the op; the summary retired once RIBLT is there,
since RIBLT with push does what the summary does without sending a short id
per object held and without sending everything to every peer. Independently
of RIBLT: let `want` have several batches in flight, and give the link
flow-control windows that grow, or no long link can be filled.

## What was measured, and how

### Methods

| name | what runs |
|---|---|
| drill | `Reconciler` as the daemon drives it (`net.rs` `converse`): fingerprints of 16 subranges, lists at ≤32, wants as soon as a list or you-lack shows a missing id, spread with `Spread`, one `want` of ≤256 ids in flight per peer (`fetch_worker`) |
| summary | `summary_messages` of 9-byte short ids; the responder sends every object absent from it, then opens the drill-down as backstop (`answer_summary`) |
| riblt | RIBLT, plain lists where cheaper, then wants as above |
| riblt+push | RIBLT; the decoding side pushes what the other lacks (its stripe of it, with several peers) and asks the other to push what it lacks |

The daemon uses the summary only above a 2 s measured round trip (Moon and
Mars here); every method was run on every link to compare.

### The RIBLT protocol tried

New ops on the `sync` service, in the experimental module
`crates/sync/src/riblt.rs`:

- op 6 `{1: label, 2: count, 3: first index, 4: symbols, 5: ids, 6: end of
  turn, 7: stripe, 8: stripes}`: coded symbols from an index, or (field 5)
  every id the sender holds;
- op 7 `{1: label, 2: status, 3: more, 4: ids, 5: end of turn}`, status 0
  decoded (ids: what you lack), 1 send `more` symbols, 2 here are all my ids,
  3 send me all yours, 4 push me these.

The initiator opens with its count and a first batch of symbols, sized to an
eighth of a round trip at the link's rate but at most three quarters of a
fresh session's congestion window (32 packets), 128 symbols at least: 363 on
the LAN, 581 on the internet, 218 on mobile, 687 on Moon and Mars. If listing
its ids is cheaper than that batch, it lists them instead; a device holding
nothing sends an empty list. The responder decodes as symbols arrive and
answers at once when symbol 0 peels empty. If it cannot, it estimates the
difference from how many symbols were non-empty before peeling (and from the
counts), and asks for more, or sends its own ids, or asks for the other's,
whichever costs fewer bytes, a round trip counting as the link's rate times
its round trip, at most 256 KiB. With several peers, each is told its stripe;
ids listed by one peer that another's stripe covers are fetched only after
that peer's push has ended, so nothing comes twice.

A symbol is the XOR of its ids (32 bytes), the XOR of their checks (8 bytes:
`BLAKE3.keyed_hash(label, id)`, first 8, little-endian), and a zigzag-varint
count: 41–43 bytes. The index mapping is the reference implementation's
(`mapping.go`), which uses floating point.

### The harness

`crates/reconcile-bench`: a discrete-event simulation (`bin/sim`) driving the
real sync code: `Reconciler`, `summary_messages`/`SummaryReader`, `Spread`,
`want_messages`, `answer_want`, `objects_messages`, and the RIBLT module.
Every message is encoded and its exact length is what the link carries
(objects as their ids with the exact encoded length, to keep memory small).
The link is modelled:

- per direction, the profile's rate; streams sent round-robin in units of up
  to about a millisecond; each packet 1168 bytes of frames (a 14-byte stream
  frame header), 32 bytes of header and tag, and 28 of IP and UDP against the
  rate; acknowledgements counted (50 bytes per two packets) but taking no time;
- congestion control as the link's (`cc.rs`): a 32-packet initial window,
  slow start, and on a loss with no queue the background window to 0.8 and
  linear growth after;
- random loss, resent a round trip and 10 ms later, streams delivering in
  order;
- the CPU time each handler takes (measured, on the i9-13900K) is added to
  that device's clock;
- not modelled: pacing, the LEDBAT background limit, the 1 MiB/256 KiB
  flow-control windows (run separately, below), taking objects in
  (`ingest`), notices, handshakes.

The receiver (node 0) opens one reconciliation with each peer, as one side
does at session open (the daemon's other side opens its own too, which would
double the reconciliation's own bytes for every method alike). "Done" is when
every device holds the union; "first" is the receiver's first new object.

`bin/real` runs the same devices over real `cardinal-link` sessions: UDP on
localhost through an in-process bottleneck with the profile's rate, delay and
loss (the pipe from `crates/link/tests/udp_path.rs`), streams opened per
reconciliation and per want as the daemon does. This was used to check the
simulation on the LAN and internet profiles. The rootless network lab was not
needed for that.

### Matrix

- Links: LAN 1 ms / 1 Gbit/s; internet 80 ms / 20 Mbit/s; mobile 300 ms /
  2 Mbit/s / 1% loss; Moon 2.6 s / 1 Mbit/s; Mars 20 min / 100 kbit/s.
- Sets: 100k ids. "lacks d": the receiver lacks d of the peer's 100k.
  "split d": each lacks d/2 the other holds. "holds 1k of 100k": the receiver
  holds 990 of the peer's and 10 of its own. "peer holds 1k": the reverse.
  "holds nothing": a new device.
- Peers: one, and three holding the same set, each on its own link.
- Objects: 300 B to 2 KiB, uniform (100k of them are 117 MB); and 60–68 KiB.
- 480 cells in the main matrix, plus variants: no CPU on the clock, want
  windows of 4 and 16, first batches of 256 and 4096 symbols, the link's
  flow-control windows, 64 KB objects (200 cells).

The full tables, every cell, are in [reconcile-tables.md](reconcile-tables.md),
and the raw rows in `results/*.csv` (`analyze.py` makes the tables,
`chart.py` the charts).

## Headline tables

One peer, objects 300 B–2 KiB, CPU included. Time until both hold everything,
and in brackets the receiver's first new object. Best (within 5%) in bold.

| link | case | drill | summary | riblt | riblt+push |
|---|---|---|---|---|---|
| LAN | lacks 1 | **9.5 ms (9.5 ms)** | 56 ms (56 ms) | 69 ms (69 ms) | 63 ms (63 ms) |
| LAN, no CPU | lacks 1 | 4.1 ms | 10 ms | 2.2 ms | **1.1 ms** |
| LAN | lacks 10k | 183 ms (25 ms) | **139 ms (40 ms)** | 311 ms (153 ms) | 196 ms (97 ms) |
| LAN | split 10k | **118 ms (28 ms)** | 221 ms (57 ms) | 304 ms (225 ms) | 181 ms (131 ms) |
| internet | lacks 1 | 324 ms (324 ms) | 626 ms (626 ms) | 233 ms (233 ms) | **153 ms (153 ms)** |
| internet | lacks 100 | 581 ms (558 ms) | 791 ms (718 ms) | 350 ms (327 ms) | **318 ms (245 ms)** |
| internet | split 1k | 1.5 s (1.2 s) | 1.9 s (734 ms) | 788 ms (445 ms) | **655 ms (364 ms)** |
| internet | lacks 10k | 9.7 s (1.1 s) | **5.7 s (682 ms)** | 9.2 s (959 ms) | **5.7 s (662 ms)** |
| internet | split 10k | 5.9 s (1.4 s) | 8.4 s (720 ms) | 5.2 s (1.1 s) | **3.5 s (1.0 s)** |
| internet | holds 1k of 100k | 83 s (814 ms) | **50 s (212 ms)** | 84 s (1.9 s) | **50 s (306 ms)** |
| internet | peer holds 1k | 83 s (341 ms) | 84 s (611 ms) | 84 s (252 ms) | **50 s (286 ms)** |
| internet | holds nothing | 84 s (335 ms) | **50 s (221 ms)** | 84 s (1.8 s) | **50 s (197 ms)** |
| mobile | lacks 1 | 1.5 s (1.5 s) | 6.8 s (6.8 s) | 1.0 s (1.0 s) | **717 ms (717 ms)** |
| mobile | split 1k | 16 s (13 s) | 21 s (7.4 s) | **6.5 s (2.7 s)** | 7.3 s (2.2 s) |
| mobile | holds nothing | 13 min (2.6 s) | **10 min (954 ms)** | 13 min (22 s) | **10 min (949 ms)** |
| Moon | lacks 1 | 10 s (10 s) | 16 s (16 s) | 5.5 s (5.5 s) | **2.9 s (2.9 s)** |
| Moon | split 1k | 38 s (31 s) | 49 s (19 s) | 20 s (12 s) | **17 s (8.9 s)** |
| Moon | lacks 10k | 4 min (32 s) | **2 min (18 s)** | 4 min (26 s) | **120 s (17 s)** |
| Mars | lacks 1 | 80 min (80 min) | 101 min (101 min) | 40 min (40 min) | **20 min (20 min)** |
| Mars | split 100 | 2.2 h (2.0 h) | 3.2 h (2.0 h) | 60 min (60 min) | **40 min (40 min)** |
| Mars | split 1k | 3.7 h (3.3 h) | 4.5 h (2.0 h) | **2.0 h (80 min)** | **2.0 h (60 min)** |
| Mars | lacks 10k | 16.6 h (3.3 h) | **4.4 h (2.0 h)** | 16.3 h (3.0 h) | **4.4 h (2.0 h)** |
| Mars | split 10k | 10.2 h (3.4 h) | 11.7 h (2.0 h) | 9.8 h (3.0 h) | **4.4 h (2.7 h)** |
| Mars | holds nothing | 5.6 d (80 min) | **5.7 h (40 min)** | 5.6 d (2.7 h) | **5.7 h (40 min)** |

The reconciliation's own bytes, both ways (the total less `objects` messages
and their packets and acks), internet, one peer. Other links differ only in
RIBLT's first batch (17 KB on the LAN, 11 KB on mobile, 31 KB on Moon and
Mars):

| case | drill | summary | riblt | riblt+push |
|---|---|---|---|---|
| lacks 1 | **4.8 KB** | 957 KB | 26 KB | 26 KB |
| lacks 100 | 210 KB | 956 KB | 33 KB | **26 KB** |
| lacks 1k | 1.2 MB | 947 KB | 148 KB | **76 KB** |
| lacks 10k | 4.5 MB | 861 KB | 1.4 MB | **636 KB** |
| split 10k | 4.6 MB | 4.3 MB | 1.2 MB | **841 KB** |
| holds nothing | 7.3 MB | **≈0** | 7.3 MB | **≈0** |

Total bytes are dominated by the objects wherever more than a few hundred
differ: 13–17 MB for 10k missing, 123–132 MB for a new device, whatever the
method. The drill-down and plain RIBLT carry 7 MB more there, half of it
wants (34 bytes an id) and half lists.

![Round trips until done](reconcile-rtts.svg)

![The reconciliation's own bytes](reconcile-bytes.svg)

## Several peers: does the load still spread?

Three peers holding the same 100k, each on its own link of the profile. MB
received by the receiver from each peer, and objects it got twice:

| link | case | method | done, 1 peer | done, 3 peers | MB from each | twice |
|---|---|---|---|---|---|---|
| internet | lacks 10k | drill | 9.7 s | 4.2 s | 5.5; 5.5; 5.5 | 0 |
| internet | lacks 10k | summary | 5.7 s | 5.8 s | 15.3; 15.3; 12.2 | 20,000 |
| internet | lacks 10k | riblt | 9.2 s | 3.7 s | 4.4; 4.4; 4.4 | 0 |
| internet | lacks 10k | riblt+push | 5.7 s | **2.4 s** | 4.2; 4.3; 4.4 | 0 |
| internet | holds nothing | drill | 84 s | 29 s | 44.2; 44.2; 44.1 | 0 |
| internet | holds nothing | summary | 50 s | 50 s | 125.3; 125.3; 121.8 | 200,000 |
| internet | holds nothing | riblt | 84 s | 29 s | 44.1; 44.1; 44.3 | 0 |
| internet | holds nothing | riblt+push | 50 s | **17 s** | 43.1; 43.2; 42.6 | 0 |
| mobile | holds nothing | drill | 13 min | 5 min | 43.4; 44.1; 46.3 | 0 |
| mobile | holds nothing | riblt+push | 10 min | **4 min** | 43.5; 43.6; 43.1 | 0 |
| Mars | lacks 10k | drill | 16.6 h | 7.8 h | 5.5; 5.5; 5.5 | 0 |
| Mars | lacks 10k | summary | 4.4 h | 4.4 h | 15.3; 15.3; 12.2 | 20,000 |
| Mars | lacks 10k | riblt+push | 4.4 h | **3.7 h** | 4.2; 4.3; 4.4 | 0 |
| Mars | holds nothing | drill | 5.6 d | 46 h | 44.2; 44.1; 44.2 | 0 |
| Mars | holds nothing | summary | 5.7 h | 5.7 h | 125.3; 125.3; 121.8 | 200,000 |
| Mars | holds nothing | riblt+push | 5.7 h | **3.8 h** | 43.1; 43.2; 42.6 | 0 |

Spreading holds for the drill-down and both RIBLT forms: each peer sends a
third, nothing comes twice. The summary breaks it, as `sync.md` says it
would: every peer sends everything. RIBLT+push spreads by stripe without
`want` at all, which is why it is the fastest with three peers. (Mars with
three peers is still bound by slow start on each link, which is why three
links are not three times faster there.)

The RIBLT side that encodes does it once for all peers: the symbols are the
same for every peer, because the checks are keyed with the label.

## CPU

Median handler time per reconciliation over all links, one peer, on the
i9-13900K, receiver / peer:

| case | drill | summary | riblt | riblt+push |
|---|---|---|---|---|
| lacks 1 | 1 / 1 ms | 10 / 19 ms | 34 / 33 ms | 32 / 30 ms |
| lacks 100 | 2 / 2 ms | 10 / 20 ms | 32 / 31 ms | 32 / 31 ms |
| lacks 10k | 29 / 26 ms | 11 / 22 ms | 54 / 52 ms | 43 / 52 ms |
| split 10k | 28 / 35 ms | 31 / 40 ms | 86 / 129 ms | 52 / 74 ms |
| holds 1k of 100k | 110 / 46 ms | 20 / 37 ms | 145 / 62 ms | 11 / 28 ms |
| holds nothing | 92 / 40 ms | 15 / 29 ms | 93 / 34 ms | 8 / 24 ms |

RIBLT's cost is coding the whole set: each id goes into about 2 ln(m) of
the first m symbols, about 1.4 million steps for 100k ids and 1,700 symbols,
plus a keyed BLAKE3 per id. A first version with a heap per index took 800
ms on the laptop; one pass over the ids per batch takes 200 ms there and
30 ms on the i9. Kept between reconciliations and updated as ids arrive
(each new id touches about 2 ln(m) symbols), it would cost nearly nothing;
that is not built. The drill-down's cost grows with the difference, RIBLT's
with the set.

## Variants

**Want batches in flight.** The daemon's `fetch_worker` asks one peer for one
batch of 256 at a time. With 16 in flight, a new device on Mars by
drill-down takes 11.3 h instead of 5.6 days, and 10k missing on the internet
6.7 s instead of 9.7 s. Push needs no window. Full table in
[reconcile-tables.md](reconcile-tables.md#want-window).

**First batch.** On Mars, a first batch of 4096 symbols costs a second round
trip under slow start (40 min instead of 20 for one missing id); 256 symbols
costs a round trip more once 1k differ (2.7 h instead of 2.3 h). On the
internet 256 symbols would have been 20–50 ms faster for small differences
(144 ms instead of 176 ms for one missing) and no slower for large ones; the
rule used (an eighth of a round trip at the rate, within the initial window)
is a reasonable default, not a tuned one.

**The link's flow-control windows as they are.** With the fixed 1 MiB
session and 256 KiB stream windows, Moon changes little, but on Mars a new
device takes 6.2 days by summary or push instead of 5.7 hours, whatever the
method: 1 MiB per 20-minute round trip is 7 kbit/s. Any method on a long link
needs windows that grow with the round trip.

**64 KB objects.** The reconciliation's own bytes are lost in the objects (a
new device moves 7 GB); the ranking of times stays, and push still saves the
want round trips: one missing on Mars 40 min by push against 100 min by
drill-down; a new device 6.6 days by summary or push against 12 days by
wants.

## Validation

`bin/real` ran 28 cells on each of the LAN and internet profiles (one and
three peers; one or two runs each, median taken) on Saint Joseph, partly
while other simulations ran there. The same cells in the simulation:

| profile | real time / simulated time | bytes, real against simulated |
|---|---|---|
| internet | median 1.17, from 1.04 to 1.48 | within 2% (up to 5% with three peers pushing) |
| LAN | median 2.37, from 1.11 to 6.30 | within 2%; 5–10% more where 100k objects move |

Selected cells (simulated / real):

| profile | case | method | done | first | bytes |
|---|---|---|---|---|---|
| internet | lacks 1 | drill | 324 / 338 ms | 324 / 337 ms | 7.0 / 7.0 KB |
| internet | lacks 1 | summary | 625 / 753 ms | 625 / 751 ms | 959 / 954 KB |
| internet | lacks 1 | riblt+push | 152 / 168 ms | 152 / 167 ms | 28 / 28 KB |
| internet | lacks 100 | drill | 581 / 664 ms | 558 / 592 ms | 337 / 335 KB |
| internet | lacks 100 | riblt+push | 317 / 334 ms | 244 / 261 ms | 153 / 152 KB |
| internet | split 1k | drill | 1.5 / 1.6 s | 1.2 / 1.3 s | 2.5 / 2.5 MB |
| internet | split 1k | riblt+push | 654 / 822 ms | 362 / 448 ms | 1.3 / 1.3 MB |
| internet | lacks 10k | summary | 5.7 / 8.3 s | 681 / 809 ms | 13 / 13 MB |
| internet | lacks 10k | riblt+push | 5.7 / 8.3 s | 661 / 760 ms | 13 / 13 MB |
| internet | holds nothing | drill | 84 / 95 s | 335 / 350 ms | 132 / 131 MB |
| internet | holds nothing | riblt+push | 50 / 74 s | 196 / 209 ms | 124 / 124 MB |
| internet, 3 peers | holds nothing | drill | 29 / 32 s | 335 / 350 ms | 139 / 138 MB |
| internet, 3 peers | holds nothing | summary | 50 / 74 s | 201 / 215 ms | 380 / 372 MB |
| internet, 3 peers | holds nothing | riblt+push | 17 / 25 s | 184 / 195 ms | 132 / 126 MB |
| LAN | lacks 1 | drill | 6.6 / 20 ms | | 7.0 / 6.9 KB |
| LAN | lacks 1 | riblt+push | 59 / 66 ms | | 19 / 18 KB |
| LAN | holds nothing | riblt+push | 1.0 / 2.7 s | | 124 / 131 MB |

On the internet the turns, round trips and bytes are as simulated; what the
simulation leaves out is the link's background limit and pacing, which hold
one long transfer to about 70% of the rate (a new device: 74 s against 50 s)
and cost the drill-down and wants less, since they rarely fill the window.
Every method is affected alike, and the order of the methods was the same in
every cell. On the LAN profile the bottleneck emulator and the link's
encryption on one machine moved about 400 Mbit/s and added a few ms per
exchange, so real LAN times are not a check of the model; the bytes are, and
RIBLT's CPU cost showed up as simulated (59 against 66 ms for one missing).
Two close LAN cells changed order (10k missing: push 399 ms and drill-down
439 ms real, against 195 and 183 simulated).

Full table: [reconcile-tables.md](reconcile-tables.md#validation).

## What a spec section would need

About 120–150 lines in `sync.md`, beside "Range reconciliation", plus test
vectors:

- **Symbol layout**: sum (32-byte XOR), check (8 bytes, which hash, keyed
  with what, byte order), count (zigzag varint); symbols written one after
  another in a bytes field; a message ≤64 KiB (1,500 symbols).
- **Index mapping**: exactly which indices each id goes to. The reference
  mapping uses `sqrt` and `ceil` on doubles; IEEE makes those exact, but a
  specification should give an integer form (a 64-bit PRNG step and an
  integer square root) with vectors, about 15 lines. Index 0 for every id.
- **Peeling and the decoded test**: pure is a count of ±1 whose check matches
  its sum; decoded is symbol 0 peeled empty. False decodes need a 64-bit
  check collision.
- **Ops 6 and 7**: fields, statuses (decoded, more, all my ids, all yours,
  push me), end of turn, what is malformed (symbols not whole, a first index
  that does not go on from the last, a stripe out of range), and that a
  device that does not know the ops ignores them, so the initiator falls back
  to the drill-down after one round trip.
- **Pushing**: objects that answer the op may come unasked, within limits as
  for a summary's answer (`net.rs` `SUMMARY_ANSWER_FROM_*`), and stripes:
  which ids peer i of k pushes, and that ids another peer's stripe covers are
  fetched only after that peer's answer.
- **Choices left to the device** (MAY): the first batch, when to list ids
  instead, how much more to ask for. Bounds a responder may set on the
  symbols it decodes.
- **Whether the drill-down remains the backstop**: RIBLT's answer is exact,
  so it is not needed for correctness; it stays for peers without the op.

The experimental module is 547 lines with its messages and docs, 750 with
tests (`crates/sync/src/riblt.rs`); the daemon glue would be about the size
of the summary's in `net.rs` (300 lines).

## What remains unmeasured

- Real daemons: the validation drove real link sessions with the same
  reconciling code, not `cardinald` with its store, `ingest`, notices and
  both sides opening a reconciliation at session open.
- Real sessions at Moon or Mars delays: they time out. Those links are
  simulation only, with an idealised link layer (no idle timeout; flow
  control only in the variant).
- Pacing and the LEDBAT background limit, and other traffic on the link.
- Phones: CPU was measured on a desktop i9 and a laptop i7, not on an
  Android device; RIBLT's set coding would be several times slower there,
  until symbols are kept between reconciliations (not built).
- Sets other than 100k; more than three peers; peers that hold different
  parts of the set; peers that go away mid-reconciliation.
- Adversaries: a peer that sends symbols that never decode, or pushes junk.
- Notices: untouched, and not compared.
