# Reconciling sets: drill-down, summary, rateless IBLT

Measured 2026-12-03 on branch `iblt` (from `main` e7d7b43, 0.1.29). An
experiment, not a spec change: nothing in the daemon uses what is added here.

The question: should rateless invertible Bloom lookup tables (RIBLT; Yang,
Gilad, Alizadeh, "Practical Rateless Set Reconciliation", SIGCOMM 2024)
replace the drill-down and the summary (`core/spec/sync.md`), on fast and slow
links, with sets close in size or wildly different, few changes or many, and
with wants still spread over several peers?

**Second round, the same day:** the two slow-link findings fixed on node
branch `slow-links` (several wants in flight; windows that grow), RIBLT
symbols kept between reconciliations, and the whole matrix run again for
all four methods before and after: see
[Before and after](#before-and-after-the-slow-link-fixes-and-kept-symbols).
In short: the fixes help every method on slow links (a new device on Mars
by drill-down 10.9 days → 34 hours, by RIBLT+push 6.2 days → 5.7 hours,
with the link's windows counted); kept symbols take RIBLT's CPU cost away
for small differences, so RIBLT+push now wins on the LAN too (one missing:
1.2 ms against 4.9 ms); and RIBLT+push is fastest or within 5% in 115 of
120 cells. The drill-down catches up where one want at a time held it back.
The first round's sections below are as they were, except where marked.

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
every cell. (Second round: the cause was the link's fixed 256 KiB stream
window, not the background limit; with windows that grow, the real runs
match the simulation. See
[Before and after](#before-and-after-the-slow-link-fixes-and-kept-symbols).) On the LAN profile the bottleneck emulator and the link's
encryption on one machine moved about 400 Mbit/s and added a few ms per
exchange, so real LAN times are not a check of the model; the bytes are, and
RIBLT's CPU cost showed up as simulated (59 against 66 ms for one missing).
Two close LAN cells changed order (10k missing: push 399 ms and drill-down
439 ms real, against 195 and 183 simulated).

Full table: [reconcile-tables.md](reconcile-tables.md#validation).

## Before and after the slow-link fixes and kept symbols

The owner asked for the two slow-link findings to be fixed whatever
becomes of RIBLT, and for kept symbols on the LAN. Three changes:

1. **Several `want`s in flight** (`slow-links` 3a5e04a, 92b8398). The
   daemon's fetcher keeps up to 8 batches of 256 ids in flight to an own
   device or a contact's (which serve 32 of a session's streams at once),
   4 to anyone else (a session opened with a token is served 8 streams and
   the rest are reset), within 32 MiB of objects come or expected per peer,
   estimated from the objects seen: ordinary entries keep all 8 out, the
   largest (256 KiB) go one batch at a time. Wants stay spread by `Spread`
   as before. Why 8: in the first round, 4 already caught the internet
   cases up and 16 helped only Mars; 8 is the most that stays a quarter of
   a contact's stream allowance and keeps the memory bound small.
2. **Receive windows that grow** (`slow-links` f30a674). A window raised
   less than two round trips after its last raise doubles first, as QUIC
   stacks tune theirs, so it settles near twice the bandwidth-delay
   product: up to 16 MiB a session (100 kbit/s at 20 minutes, 1 Gbit/s at
   130 ms), a stream's up to its session's, and 32 MiB of growth for all
   of a device's sessions together, on top of the initial 1 MiB each: a
   phone with forty sessions has 40 MiB of initial windows already, and
   growth adds at most 32 MiB, enough for two sessions on the longest paths
   or many ordinary ones, which barely grow. A stream's send buffer, which
   holds what is not yet acknowledged, now holds what the peer's window
   lets out (it was a fixed 1 MiB, a second cap on long paths). Background
   priority and the congestion controller are untouched. Over TCP, with no
   round trip measured, windows keep their initial size.
3. **Kept RIBLT symbols** (`iblt` 6ca029c). A set's first 4,096 symbols
   (192 KiB) are kept and changed as ids come and go, about 17 symbols an
   id; an encoder gives them and codes the set only past them, a decoder
   subtracts them likewise. In the measurement each device's are made
   before the clock starts, as a device would have them from before, and
   each object that arrives updates them on the clock.

`slow-links` passed the release tier on Saint Joseph (103 binaries, 1,202
tests, fmt, clippy, the Android build, doc-tests, API tables) after one
clippy fix.

"Before" below is the node as on `main`: one want in flight and the fixed
1 MiB/256 KiB windows (which the first round's main matrix left out),
RIBLT symbols coded each time. "After" is all three changes. Everything
else as in the first round; CPU on the i9, two runs at a time.

### Time until both hold everything (first new object in brackets where it moved)

| link | case | peers | drill | summary | riblt | riblt+push |
|---|---|---|---|---|---|---|
| LAN | lacks 1 | 1 | 6.6 → 4.9 ms | 39 → 37 ms | 59 → **2.2 ms** | 58 → **1.2 ms** |
| LAN | split 1k | 1 | 30 → 31 ms | 64 → 63 ms | 84 → **14 ms** | 82 → **12 ms** |
| LAN | lacks 10k | 1 | 182 → **132 ms** | **139 → 139 ms** | 251 → 168 ms | 196 → 162 ms |
| LAN | holds nothing | 1 | 1.5 → **1.0 s** | **1.0 → 1.0 s** | 1.6 → 1.1 s | **1.0 → 1.0 s** |
| internet | lacks 1 | 1 | 324 → 324 ms | 624 → 624 ms | 232 → 172 ms | 152 → **91 ms** |
| internet | split 1k | 1 | 1.5 → 1.5 s | 1.9 → 1.8 s | 786 → 625 ms | 654 → **584 ms** |
| internet | lacks 10k | 1 | 9.7 → 6.5 s | **5.7 → 5.7 s** | 9.2 → 5.9 s | **5.7 → 5.6 s** |
| internet | split 10k | 1 | 5.9 → 6.7 s | 8.4 → 7.2 s | 5.2 → 3.7 s | 3.5 → **3.4 s** |
| internet | holds nothing | 1 | 84 → 52 s | **50 → 50 s** | 84 → 52 s | **50 → 50 s** |
| internet | holds nothing | 3 | 29 → 18 s | 50 → 50 s | 29 → 19 s | **17 → 17 s** |
| mobile | lacks 1 | 1 | 1.5 → 1.5 s | 6.8 → 6.8 s | 1.0 → 0.96 s | 0.72 → **0.66 s** |
| mobile | holds nothing | 1 | 13 → **10 min** (first 2.6 → 5.7 s) | **10 → 10 min** | 13 → **10 min** | **10 → 10 min** |
| Moon | split 10k | 1 | 2 → 2 min | 4 → 3 min | 2 min → 82 s | 84 → **76 s** |
| Moon | holds nothing | 1 | 37 → **17 min** | 20 → **17 min** | 37 → **17 min** | 20 → **17 min** |
| Mars | lacks 1 | 1 | 80 → 80 min | 120 → 101 min | 40 → 40 min | **20 → 20 min** |
| Mars | split 1k | 1 | 4.3 → 3.7 h | 5.8 → 4.5 h | 2.3 → **2.0 h** | 2.0 → **2.0 h** |
| Mars | lacks 10k | 1 | 29.7 → 7.1 h | 17.3 → **4.4 h** | 29.0 → 6.4 h | 17.0 → **4.4 h** |
| Mars | split 10k | 1 | 16.4 → 6.2 h | 24.9 → 7.3 h | 15.7 → 5.4 h | 10.3 → **4.4 h** |
| Mars | holds nothing | 1 | 10.9 d → 34 h | 6.2 d → **5.7 h** | 11.1 d → 36 h | 6.2 d → **5.7 h** |
| Mars | holds nothing | 3 | 3.7 d → 13 h | 6.2 d → 5.7 h | 3.8 d → 14 h | 2.1 d → **4.1 h** |

64 KB objects, where the windows mattered most (one peer):

| link | case | drill | summary | riblt | riblt+push |
|---|---|---|---|---|---|
| Moon | holds nothing | 18.4 → 15.7 h | 18.1 → **15.5 h** | 18.4 → 15.6 h | 18.1 → **15.5 h** |
| Mars | split 1k | 45 → 6.3 h | 3.6 d → 8.3 h | 43 → **4.0 h** | 43 → **4.0 h** |
| Mars | lacks 10k | 35 d → 34 h | 35 d → **20 h** | 35 d → 34 h | 35 d → **20 h** |
| Mars | holds nothing | 351 → 12.7 d | 348 → **6.6 d** | 351 → 12.8 d | 348 → **6.6 d** |

What the changes did:

- **Windows that grow** are what Moon and Mars needed: with the fixed
  windows a stream carried 256 KiB a round trip, and every method was held
  to that (a new device with 64 KB objects: 348 days on Mars; 6.6 days, the
  link's own rate, after). They also explain the gap the first round's
  validation found on the internet: real bulk transfers there ran at 70%
  of the rate, which the first report put down to the background limit;
  with the windows grown, the real runs match the simulation (a new
  device: 51 s real against 50 s simulated, against 74 s before).
- **Several wants** bring the drill-down and plain RIBLT up to the link on
  the internet (a new device 84 → 52 s, 10k missing 9.7 → 6.5 s) and to
  within 1.4–6× of push on Mars, where 8 batches of ordinary entries (about
  2.4 MB) still do not fill a 20-minute round trip (15 MB). The first
  object of a new device on mobile comes later (2.6 → 5.7 s), because
  eight batches now share the link from the start; and the drill-down with
  10k split each way on the internet slows (5.9 → 6.7 s), its turns now
  sharing the link with eight batches of objects.
- **Kept symbols** remove RIBLT's CPU cost for small differences: on the
  LAN one missing id takes 1.2 ms by RIBLT+push against 4.9 ms by the
  drill-down; split 1k, 12 against 31 ms. With 10k differences the decode
  goes past the kept symbols and codes the set (about 35 ms a side), and
  the drill-down is as fast. Updating the kept symbols as 100k objects
  arrive costs about 20 ms in all.
- **The order of the methods** changes only where the drill-down and
  plain RIBLT were held back by one want at a time: they now tie push and
  the summary on the internet for large one-sided differences. RIBLT+push
  stays fastest or within 5% in 115 of the 120 cells of the main matrix
  (one and three peers). The exceptions: three LAN cells with 10k
  differing, where decoding goes past the kept symbols and the drill-down
  wins (10k missing, one peer: 132 ms against 162 ms), and mobile with 1k
  and 10k split, where plain RIBLT's wants beat push by 13% and 5%.

CPU per reconciliation, median over the links, one peer, receiver / peer:

| case | drill | summary | riblt before → after | riblt+push before → after |
|---|---|---|---|---|
| lacks 1 | 1 / 0 ms | 9 / 18 ms | 30 / 30 → 0 / 0 ms | 30 / 30 → 0 / 0 ms |
| lacks 100 | 2 / 2 ms | 10 / 18 ms | 31 / 30 → 0 / 0 ms | 30 / 30 → 0 / 0 ms |
| lacks 10k | 27 / 24 ms | 13 / 21 ms | 52 / 51 → 38 / 33 ms | 42 / 51 → 28 / 33 ms |
| split 10k | 24 / 33 ms | 30 / 37 ms | 54 / 73 → 37 / 56 ms | 49 / 67 → 32 / 51 ms |

### Real link sessions, before and after

The validation cells again on real `cardinal-link` sessions (UDP on
localhost through the emulated bottleneck), `bin/real` built from the
commit before the fixes (6ac9b19, the link as on `main`) and after, run
alternately. Medians of two runs where there were two:

| link | case | peers | drill: before → after | summary: before → after | riblt: before → after | riblt+push: before → after |
|---|---|---|---|---|---|---|
| lan | lacks 1 | 1 | 19 ms → 21 ms | 69 ms → 67 ms | 70 ms → 8.8 ms | 70 ms → 5.9 ms |
| lan | lacks 100 | 1 | 36 ms → 33 ms | 70 ms → 69 ms | 80 ms → 18 ms | 75 ms → 12 ms |
| lan | lacks 10k | 1 | 439 ms → 329 ms | 342 ms → 228 ms | 510 ms → 309 ms | 388 ms → 281 ms |
| lan | split 1k | 1 | 95 ms → 81 ms | 127 ms → 113 ms | 128 ms → 48 ms | 120 ms → 37 ms |
| lan | split 1k | 3 | 100 ms → 88 ms | 220 ms → 216 ms | 150 ms → 41 ms | 131 ms → 39 ms |
| lan | holds nothing | 1 | 3.9 s → 2.2 s | 2.7 s → 1.9 s | 3.9 s → 2.3 s | 2.8 s → 1.9 s |
| lan | holds nothing | 3 | 2.8 s → 2.7 s | 6.4 s → 8.6 s | 2.7 s → 2.6 s | 2.3 s → 2.3 s |
| internet | lacks 1 | 1 | 339 ms → 340 ms | 753 ms → 668 ms | 262 ms → 182 ms | 178 ms → 101 ms |
| internet | lacks 100 | 1 | 666 ms → 663 ms | 923 ms → 835 ms | 420 ms → 350 ms | 338 ms → 266 ms |
| internet | lacks 10k | 1 | 11 s → 7.2 s | 8.3 s → 6.1 s | 11 s → 6.2 s | 8.3 s → 6.0 s |
| internet | split 1k | 1 | 1.6 s → 1.6 s | 2.3 s → 1.9 s | 976 ms → 1.1 s | 839 ms → 703 ms |
| internet | split 1k | 3 | 1.4 s → 1.6 s | 2.5 s → 2.2 s | 861 ms → 1.0 s | 833 ms → 692 ms |
| internet | holds nothing | 1 | 95 s → 52 s | 74 s → 51 s | 97 s → 52 s | 74 s → 51 s |
| internet | holds nothing | 3 | 33 s → 19 s | 74 s → 51 s | 34 s → 19 s | 25 s → 17 s |

On the internet profile the fixes show as simulated: a new device 95 → 52 s
by drill-down and 74 → 51 s by summary or push (the link now filled), and
kept symbols take 60–80 ms off RIBLT. The real runs after are within 1.01
to 1.72 times the simulation (median 1.06; before it was 1.17), bytes
within 2%. Two cells moved the wrong way: plain RIBLT with 1k split (976 ms
→ 1.1 s) and the drill-down with 1k split across three peers (1.4 → 1.6 s),
as the simulation's drill-down with 10k split did, the wants now sharing
the link with the turns. On the LAN profile, where the emulator on
localhost is the bottleneck as before, RIBLT with kept symbols drops from
70 ms to 6–9 ms for one missing id, and the summary with three peers took
longer (6.4 → 8.6 s, three times 124 MB through the emulator).

The full before-and-after tables (every case, one and three peers, 64 KB
objects, the validation cells) are in
[reconcile-tables.md](reconcile-tables.md#before-and-after-the-slow-link-fixes-and-kept-symbols);
the rows in `results/before.csv`, `after.csv`, `big-before.csv`,
`big-after.csv`, `validate-*-before.csv` and `validate-*-after.csv`.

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

## Slow and mixed links, as D113 was built (node branch `simplify`)

Measured 2026-12-03 with `crates/reconcile-bench/src/bin/topo.rs`, after D113
was built into the daemon. The simulation now links devices to each other,
not only to one receiver, with a profile per link; every device opens an
exchange (or a drill-down) with every other at once, as `sync_all` does on
each side of a session; and a device that takes new objects tells its other
peers its newest (`heads`), which a peer lacking it fetches from that device
and reconciles with it for the rest, as the daemon does for missing parents.
RIBLT runs the daemon's own exchange (`cardinal_sync::exchange`) with the
daemon's choices (stripes capped at a round trip with several peers, `push
me` only with one, a listed id waiting for any push of its stripe to end).
"Main" is node main's daemon (92b8398): the drill-down, the same Spread, 8
want batches in flight. The slow link is 1.5 Mbit/s each way with an 80 ms
round trip; fast links are the internet profile (20 Mbit/s, 80 ms) unless
said. Objects are entries of 300 B to 2 KiB. Raw rows are in
`benchmarks/results/topo-*.csv`.

"This branch" is D113 with the fetcher this branch also changed
(`cardinald/src/exchange.rs`, `Flow`): each device asks for what it lacks in
an order of its own (as its blob fetches already did), leaves out of a batch
what it came to hold meanwhile, and asks a peer one batch of 8 ids at first,
doubling the batch to 256 and then the window to 8 while each answer comes
within 250 ms beyond two round trips, or at least half as fast as the best
peer's; an answer that does neither halves the batch and leaves one in
flight. "D113, wants as on main" is D113 with main's fetcher, to tell the
two changes apart.

### One slow device holds what three peers lack

A device on the slow link holds N new entries that three peers lack; the
three hold the other 10,000 and are linked to each other by fast links.
Copies: the bytes of objects the slow device sent, over the bytes of the N
entries.

| N | variant | slow device sent (copies) | all done |
|---|---|---|---|
| 100 | main (drill-down) | 3.01 | 1.6 s |
| 100 | D113, wants as on main | 3.01 | 0.9 s |
| 100 | this branch | 2.26 | 1.0 s |
| 1,000 | main (drill-down) | 3.01 | 9.8 s |
| 1,000 | D113, wants as on main | 3.01 | 7.4 s |
| 1,000 | this branch | 1.64 | 4.9 s |
| 10,000 | main (drill-down) | 3.01 | 75.0 s |
| 10,000 | D113, wants as on main | 3.01 | 74.4 s |
| 10,000 | this branch | 1.11 | 36.4 s |

With LAN links between the three: 1.33 copies for 1,000, 1.06 for 10,000.

- **D113 alone sends no more than main, and no less: every entry once per
  peer.** The slow device pushes nothing (it does not help others), so each
  peer fetches the whole difference with `want`; and each asks it for the
  same ids, ascending, 8 batches of 256 at once, before any of them holds
  anything to pass on. Its wire bytes are lower than main's (4.0 MB against
  5.3 MB for 1,000 entries): the exchange costs less than the drill-down.
- **The fetcher makes the "about once" true.** Asked in different orders,
  and a little at a time, the slow device sends each peer different entries
  first; the peers pass them on to each other over their fast links, and
  their next batches to the slow device leave out what they hold by then.
  10,000 entries: 1.11 copies, in half the time. A small difference
  arrives at all three at once and is still sent about twice (2.26 copies
  for 100 entries, 110 KB): there is no time for anything to pass between
  the peers first.
- Letting the slow device push its stripe changes little (1.10 against
  1.11 copies for 10,000): with three peers the cap is a round trip of the
  slow link, a few entries. Main with this branch's fetcher sends about as
  little (1.11), but its drill-down costs more on the wire (18.2 MB
  against 15.7 MB).

### A new device, one fast peer and one slow

A new device (holding nothing) and two peers that hold the same 20,000
entries (about 22 MB), one on the internet profile and one on the slow
link. Done: when the new device holds everything. The slow link alone
would take about two minutes.

| variant | fast peer alone | fast and slow peer |
|---|---|---|
| main (drill-down) | 10.7 s | 16.4 s |
| D113, wants as on main | 10.4 s | 21.9 s |
| D113, wants as on main, stripes uncapped | 10.4 s | 21.9 s |
| this branch | 10.4 s | 12.6 s |
| this branch, stripes uncapped | 10.4 s | 13.1 s |

- With the cap, a slow peer's push is a small head start, and it does not
  hold back the stripe it was named: the bulk goes by `want`.
- But with main's fetcher the slow peer still sets the pace, by `want`:
  eight batches of 256 are asked of it at once and take it about 12 s, and
  the last of them arrive after the fast peer has sent everything else.
  The adaptive fetcher asks it for a little at a time, so it sends what it
  can (2.1 MB of 22) and the fast peer the rest: 12.6 s, against 10.4 s
  for the fast peer alone.
- With one peer, the exchange the new device answers (the peer's own)
  lists everything the exchange it opened is pushing; read as waiting for
  that push, it is fetched once (before that reading, everything came
  twice: 48.6 MB for 22).

### What the fetcher costs elsewhere

The matrix's star (one receiver, peers on equal links), RIBLT with push,
windows that grow, symbols kept: with this branch's fetcher against main's.

| link | case | 1 peer | 3 peers, main's fetcher | 3 peers, this branch's |
|---|---|---|---|---|
| internet | new | 50.1 s (both) | 18.5 s | 19.1 s |
| internet | one-10000 | 5.6 s (both) | 2.93 s | 3.21 s |
| mobile | new | 606 s (both) | 224 s | 256 s |
| mobile | one-10000 | 64.0 s (both) | 34.0 s | 30.2 s |
| lan | new | 1.00 s (both) | 0.367 s | 0.376 s |
| lan, internet, mobile | one-1, one-100 | the same | the same | the same |

With one peer nothing changes (a single peer pushes the whole difference).
With three equal peers a large difference takes up to 14% longer, from
the first batches being small; a mobile one with 10,000 missing is 11%
faster.
