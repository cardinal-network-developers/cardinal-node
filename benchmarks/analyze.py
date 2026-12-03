#!/usr/bin/env python3
"""Tables for benchmarks/reconcile.md from the CSVs in benchmarks/results/.

    python3 -I benchmarks/analyze.py benchmarks/results > tables.md
"""

import csv
import os
import statistics
import sys

R = sys.argv[1] if len(sys.argv) > 1 else "benchmarks/results"
METHODS = ["drill", "summary", "riblt", "riblt+push"]
LINKS = ["lan", "internet", "mobile", "moon", "mars"]
RTT = {"lan": 0.001, "internet": 0.08, "mobile": 0.3, "moon": 2.6, "mars": 1200.0}
CASES = ["one-1", "one-10", "one-100", "one-1000", "one-10000",
         "split-10", "split-100", "split-1000", "split-10000", "r1k", "p1k", "new"]
CASE_NAME = {
    "one-1": "lacks 1", "one-10": "lacks 10", "one-100": "lacks 100",
    "one-1000": "lacks 1k", "one-10000": "lacks 10k",
    "split-10": "split 10", "split-100": "split 100", "split-1000": "split 1k",
    "split-10000": "split 10k", "r1k": "holds 1k of 100k",
    "p1k": "peer holds 1k", "new": "holds nothing",
}


def load(name):
    path = os.path.join(R, name)
    if not os.path.exists(path):
        return []
    with open(path) as f:
        if name.startswith("validate-real"):
            fields = ("kind,link,case,peers,objects,method,window,first_s,recv_done_s,all_done_s,"
                      "up_bytes,down_bytes,down_per_peer,up_per_peer,cpu_recv_s,cpu_peers_s,dropped").split(",")
            return list(csv.DictReader(f, fieldnames=fields))
        return [r for r in csv.DictReader(f) if r.get("link") != "link"]


def num(x):
    return float(x) if x not in ("", None) else None


def t(secs, link=None):
    """A time, in a unit that suits it."""
    if secs is None:
        return "—"
    if secs < 1:
        return f"{secs * 1000:.0f} ms" if secs >= 0.01 else f"{secs * 1000:.1f} ms"
    if secs < 120:
        return f"{secs:.1f} s" if secs < 10 else f"{secs:.0f} s"
    if secs < 7200:
        return f"{secs / 60:.0f} min"
    if secs < 172800:
        return f"{secs / 3600:.1f} h"
    return f"{secs / 86400:.1f} d"


def b(n):
    if n is None:
        return "—"
    n = float(n)
    if n < 1e3:
        return f"{n:.0f} B"
    if n < 1e6:
        return f"{n / 1e3:.0f} KB" if n >= 1e4 else f"{n / 1e3:.1f} KB"
    if n < 1e9:
        return f"{n / 1e6:.0f} MB" if n >= 1e7 else f"{n / 1e6:.1f} MB"
    return f"{n / 1e9:.1f} GB"


def index(rows, window=None):
    out = {}
    for r in rows:
        if window is not None and r.get("window", "1") != window:
            continue
        key = (r["link"], r["case"], r["peers"], r["method"])
        out.setdefault(key, []).append(r)
    return out


def med(rs, col):
    v = [num(r[col]) for r in rs if num(r[col]) is not None]
    return statistics.median(v) if v else None


def total(r):
    return int(r["up_bytes"]) + int(r["down_bytes"])


# Wire bytes per stream byte of a full packet: 1154 stream bytes travel in
# 1200 bytes (frame header, data header and tag) plus half an ack (25).
PACKET = (1154 + 46 + 25) / 1154


def overhead(r):
    """The reconciliation's own bytes: the total less the objects messages
    and their share of packet headers and acks."""
    return max(0, total(r) - (int(r["up_obj"]) + int(r["down_obj"])) * PACKET)


def best(cells):
    """Index of the smallest value, for bold."""
    vals = [c for c in cells if c is not None]
    if not vals:
        return set()
    m = min(vals)
    return {i for i, c in enumerate(cells) if c is not None and c <= m * 1.05}


def row(label, vals, fmt, bold=True):
    bs = best(vals) if bold else set()
    cells = []
    for i, v in enumerate(vals):
        s = fmt(v)
        cells.append(f"**{s}**" if i in bs and len([x for x in vals if x is not None]) > 1 else s)
    return "| " + label + " | " + " | ".join(cells) + " |"


def main_tables(rows, peers="1", title=""):
    ix = index(rows)
    out = []
    for link in LINKS:
        if not any(k[0] == link and k[2] == peers for k in ix):
            continue
        out.append(f"\n#### {link.capitalize()}{title}\n")
        out.append("Time to every device holding everything, then (in brackets) time to the "
                   "receiver's first new object; bytes on the wire both ways, and of them "
                   "the reconciliation's own (the total less `objects` messages and their packet "
                   "headers and acks).\n")
        hdr = "| case | " + " | ".join(f"{m} done (first)" for m in METHODS) + " | " + \
              " | ".join(f"{m} bytes (own)" for m in METHODS) + " |"
        out.append(hdr)
        out.append("|" + "---|" * (1 + 2 * len(METHODS)))
        for c in CASES:
            cells = []
            dones = []
            for m in METHODS:
                rs = ix.get((link, c, peers, m))
                dones.append(med(rs, "all_done_s") if rs else None)
            bd = best(dones)
            for i, m in enumerate(METHODS):
                rs = ix.get((link, c, peers, m))
                if not rs:
                    cells.append("—")
                    continue
                s = f"{t(med(rs, 'all_done_s'))} ({t(med(rs, 'first_s'))})"
                cells.append(f"**{s}**" if i in bd else s)
            tots = []
            for m in METHODS:
                rs = ix.get((link, c, peers, m))
                tots.append((total(rs[0]), overhead(rs[0])) if rs else None)
            bo = best([x[1] if x else None for x in tots])
            for i, x in enumerate(tots):
                if x is None:
                    cells.append("—")
                    continue
                s = f"{b(x[0])} ({b(x[1])})"
                cells.append(f"**{s}**" if i in bo else s)
            out.append(f"| {CASE_NAME[c]} | " + " | ".join(cells) + " |")
    return "\n".join(out)


def spread_table(rows):
    ix = index(rows)
    out = ["| link | case | method | done, 1 peer | done, 3 peers | received from each of 3 (MB) | objects twice |",
           "|---|---|---|---|---|---|---|"]
    for link in ["internet", "mobile", "mars"]:
        for c in ["one-10000", "split-10000", "new"]:
            for m in METHODS:
                r1 = ix.get((link, c, "1", m))
                r3 = ix.get((link, c, "3", m))
                if not r3:
                    continue
                r = r3[0]
                per = "; ".join(f"{int(x) / 1e6:.1f}" for x in r["down_per_peer"].split(";"))
                out.append(f"| {link} | {CASE_NAME[c]} | {m} | {t(med(r1, 'all_done_s')) if r1 else '—'} | "
                           f"{t(num(r['all_done_s']))} | {per} | {r['dup']} |")
    return "\n".join(out)


def cpu_table(rows):
    ix = index(rows)
    out = ["| case | " + " | ".join(f"{m} receiver / peer" for m in METHODS) + " |",
           "|---|" + "---|" * len(METHODS)]
    for c in ["one-1", "one-100", "one-10000", "split-10000", "r1k", "new"]:
        cells = []
        for m in METHODS:
            rs = [r for link in LINKS for r in ix.get((link, c, "1", m), [])]
            if not rs:
                cells.append("—")
                continue
            rc = statistics.median(float(r["cpu_recv_s"]) for r in rs)
            pc = statistics.median(float(r["cpu_peers_s"].split(";")[0]) for r in rs)
            cells.append(f"{rc * 1000:.0f} / {pc * 1000:.0f} ms")
        out.append(f"| {CASE_NAME[c]} | " + " | ".join(cells) + " |")
    return "\n".join(out)


def validation_table(real, sim):
    six = index(sim)
    rix = {}
    for r in real:
        # real rows: real,link,case,peers,objects,method,window,first,recv,all,up,down,...
        rix.setdefault((r["link"], r["case"], r["peers"], r["method"]), []).append(r)
    out = ["| link | case | peers | method | done: sim / real | first: sim / real | bytes: sim / real |",
           "|---|---|---|---|---|---|---|"]
    ratios = {}
    for key in sorted(rix, key=lambda k: (LINKS.index(k[0]), CASES.index(k[1]), k[2], METHODS.index(k[3]))):
        rr = rix[key]
        ss = six.get(key)
        if not ss:
            continue
        sd, rd = med(ss, "all_done_s"), med(rr, "all_done_s")
        sf, rf = med(ss, "first_s"), med(rr, "first_s")
        sb = total(ss[0])
        rb = statistics.median(int(r["up_bytes"]) + int(r["down_bytes"]) for r in rr)
        if sd and rd:
            ratios.setdefault(key[0], []).append(rd / sd)
        out.append(f"| {key[0]} | {CASE_NAME[key[1]]} | {key[2]} | {key[3]} | {t(sd)} / {t(rd)} | "
                   f"{t(sf)} / {t(rf)} | {b(sb)} / {b(rb)} |")
    summary = []
    for link, v in ratios.items():
        summary.append(f"{link}: real/sim time median {statistics.median(v):.2f}, "
                       f"range {min(v):.2f}–{max(v):.2f} over {len(v)} cells")
    return "\n".join(out), summary


def variant_table(rows, col_key, title_vals):
    out = []
    ix = {}
    for r in rows:
        ix.setdefault((r["link"], r["case"], r["peers"], r["method"], r[col_key]), r)
    keys = sorted({k[:4] for k in ix}, key=lambda k: (LINKS.index(k[0]), CASES.index(k[1]), k[2], METHODS.index(k[3])))
    out.append("| link | case | peers | method | " + " | ".join(f"{col_key}={v}: done / bytes" for v in title_vals) + " |")
    out.append("|---|---|---|---|" + "---|" * len(title_vals))
    for k in keys:
        cells = []
        for v in title_vals:
            r = ix.get(k + (v,))
            cells.append(f"{t(num(r['all_done_s']))} / {b(total(r))}" if r else "—")
        out.append(f"| {k[0]} | {CASE_NAME[k[1]]} | {k[2]} | {k[3]} | " + " | ".join(cells) + " |")
    return "\n".join(out)


CELLS = [
    ("lan", "one-1", "1"), ("lan", "split-1000", "1"), ("lan", "one-10000", "1"),
    ("internet", "one-1", "1"), ("internet", "split-1000", "1"), ("internet", "one-10000", "1"),
    ("internet", "new", "1"), ("internet", "new", "3"),
    ("mobile", "one-1", "1"), ("mobile", "split-1000", "1"), ("mobile", "new", "1"),
    ("moon", "one-1", "1"), ("moon", "split-10000", "1"), ("moon", "new", "1"),
    ("mars", "one-1", "1"), ("mars", "split-1000", "1"), ("mars", "one-10000", "1"),
    ("mars", "split-10000", "1"), ("mars", "new", "1"), ("mars", "new", "3"),
]


def before_after(before, after, cells=CELLS, col="all_done_s"):
    bi, ai = index(before), index(after)
    out = ["| link | case | peers | " + " | ".join(f"{m}: before → after" for m in METHODS) + " |",
           "|---|---|---|" + "---|" * len(METHODS)]
    for link, c, k in cells:
        cells_ = []
        for m in METHODS:
            b_, a_ = bi.get((link, c, k, m)), ai.get((link, c, k, m))
            if not b_ or not a_:
                cells_.append("—")
                continue
            cells_.append(f"{t(med(b_, col))} → {t(med(a_, col))}")
        out.append(f"| {link} | {CASE_NAME[c]} | {k} | " + " | ".join(cells_) + " |")
    return "\n".join(out)


def before_after_all(before, after, peers="1"):
    """Every case and link: the fastest method before and after."""
    bi, ai = index(before), index(after)
    out = ["| link | case | " + " | ".join(f"{m}" for m in METHODS) + " |",
           "|---|---|" + "---|" * len(METHODS)]
    for link in LINKS:
        for c in CASES:
            row_ = []
            for m in METHODS:
                b_, a_ = bi.get((link, c, peers, m)), ai.get((link, c, peers, m))
                row_.append(f"{t(med(b_, 'all_done_s'))} → {t(med(a_, 'all_done_s'))}" if b_ and a_ else "—")
            out.append(f"| {link} | {CASE_NAME[c]} | " + " | ".join(row_) + " |")
    return "\n".join(out)


if __name__ == "__main__":
    before, after = load("before.csv"), load("after.csv")
    if before and after:
        print("## Before and after the slow-link fixes and kept symbols\n")
        print("Before: one `want` in flight, the link's fixed 1 MiB/256 KiB windows, RIBLT "
              "symbols coded each time. After: up to eight `want`s in flight within 32 MiB, "
              "windows that grow to the path, RIBLT symbols kept.\n")
        print("### Time until both hold everything\n")
        print(before_after(before, after))
        print("\n### The receiver's first new object\n")
        print(before_after(before, after, col="first_s"))
        print("\n### Every case, one peer\n")
        print(before_after_all(before, after))
        print("\n### Every case, three peers\n")
        print(before_after_all(before, after, "3"))
        print("\n### CPU, before\n")
        print(cpu_table(before))
        print("\n### CPU, after\n")
        print(cpu_table(after))
        print("\n### After, every cell, one peer\n")
        print(main_tables(after, "1", ", after"))
        print("\n### After, every cell, three peers\n")
        print(main_tables(after, "3", ", after, three peers"))
        bb, ba = load("big-before.csv"), load("big-after.csv")
        if bb and ba:
            print("\n### 64 KB objects, before and after\n")
            print(before_after(bb, ba, [(l, c, k) for l in LINKS for c in ["one-1", "one-10000", "split-1000", "new"] for k in ["1", "3"]]))
        rb, ra = load("validate-real-before.csv"), load("validate-real-after.csv")
        if rb and ra:
            print("\n### Real link sessions, before and after\n")
            print("Medians of the runs; `bin/real` built from the commit before the fixes "
                  "(6ac9b19) and after.\n")
            print(before_after(rb, ra, sorted({(r["link"], r["case"], r["peers"]) for r in ra},
                                              key=lambda k: (LINKS.index(k[0]), CASES.index(k[1]), k[2]))))
        vr, vs = load("validate-real-after.csv"), load("validate-sim-after.csv")
        if vr and vs:
            tab, summ = validation_table(vr, vs)
            print("\n### Validation, after\n")
            print("\n".join("- " + x for x in summ))
            print()
            print(tab)
    main = load("main.csv")
    print("## Main matrix, one peer\n")
    print(main_tables(main, "1"))
    print("\n## Main matrix, three peers\n")
    print(main_tables(main, "3", ", three peers"))
    print("\n## Spreading\n")
    print(spread_table(main))
    print("\n## CPU\n")
    print(cpu_table(main))
    real, vsim = load("validate-real.csv"), load("validate-sim.csv")
    if real and vsim:
        tab, summ = validation_table(real, vsim)
        print("\n## Validation\n")
        print("\n".join("- " + s for s in summ))
        print()
        print(tab)
    nocpu = load("nocpu.csv")
    if nocpu:
        print("\n## Without CPU on the clock\n")
        print(main_tables(nocpu, "1", ", no CPU"))
    win = load("window.csv")
    if win:
        base = [r for r in main if r["case"] in {x["case"] for x in win}]
        print("\n## Want window\n")
        print(variant_table(base + win, "window", ["1", "4", "16"]))
    first = load("first.csv")
    if first:
        print("\n## First batch\n")
        vals = sorted({r["first_symbols"] for r in first}, key=int)
        print(variant_table(first, "first_symbols", vals))
    flow = load("flow.csv")
    if flow:
        print("\n## With the link's flow-control windows\n")
        base = [dict(r, flow="no") for r in main if r["link"] in ("moon", "mars") and r["peers"] == "1"
                and r["case"] in {x["case"] for x in flow}]
        print(variant_table(base + [dict(r, flow="yes") for r in flow], "flow", ["no", "yes"]))
    big = load("big.csv")
    if big:
        print("\n## 64 KB objects, one peer\n")
        print(main_tables(big, "1", ", 64 KB objects"))
        print("\n## 64 KB objects, three peers\n")
        print(main_tables(big, "3", ", 64 KB objects, three peers"))
