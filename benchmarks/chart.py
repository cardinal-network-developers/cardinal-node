#!/usr/bin/env python3
"""Two SVG charts for benchmarks/reconcile.md, from benchmarks/results/main.csv.

    python3 -I benchmarks/chart.py benchmarks/results benchmarks
"""

import csv
import math
import os
import sys

R = sys.argv[1]
OUT = sys.argv[2]
METHODS = ["drill", "summary", "riblt", "riblt+push"]
LIGHT = ["#257de0", "#f47230", "#00b894", "#f2a600"]
DARK = ["#338ced", "#e76624", "#00a888", "#d28e05"]
LINKS = ["lan", "internet", "mobile", "moon", "mars"]
RTT = {"lan": 0.001, "internet": 0.08, "mobile": 0.3, "moon": 2.6, "mars": 1200.0}
DS = [1, 10, 100, 1000, 10000]

rows = list(csv.DictReader(open(os.path.join(R, "main.csv"))))
data = {}
for r in rows:
    if r["peers"] != "1" or r["window"] != "1" or not r["case"].startswith("one-"):
        continue
    d = int(r["case"][4:])
    own = max(1000.0, int(r["up_bytes"]) + int(r["down_bytes"])
              - (int(r["up_obj"]) + int(r["down_obj"])) * (1154 + 46 + 25) / 1154)
    data[(r["link"], r["method"], d)] = (float(r["all_done_s"]), own)


def style():
    s = ["<style>", ".bg{fill:#ffffff}", ".ink{fill:#191919}", ".ink2{fill:#666666}",
         ".grid{stroke:#e6e6e6}", ".axis{stroke:#999999}"]
    for i, c in enumerate(LIGHT):
        s.append(f".s{i}{{stroke:{c}}} .f{i}{{fill:{c}}}")
    s.append("@media (prefers-color-scheme: dark){.bg{fill:#191919}.ink{fill:#efefef}"
             ".ink2{fill:#9c9c9c}.grid{stroke:#333333}.axis{stroke:#666666}")
    for i, c in enumerate(DARK):
        s.append(f".s{i}{{stroke:{c}}} .f{i}{{fill:{c}}}")
    s.append("}")
    s.append("text{font-family:system-ui,-apple-system,Segoe UI,sans-serif;font-size:11px}")
    s.append("</style>")
    return "\n".join(s)


def chart(path, title, value, ylabel, ylog_ticks, fmt):
    pw, ph = 200, 170
    left, top, gap = 54, 84, 26
    W = left + len(LINKS) * (pw + gap) + 70
    H = top + ph + 52
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}" role="img">',
           f"<title>{title}</title>", style(),
           f'<rect class="bg" x="0" y="0" width="{W}" height="{H}"/>',
           f'<text class="ink" x="{left}" y="20" style="font-size:13px;font-weight:600">{title}</text>']
    # legend
    x = left
    for i, m in enumerate(METHODS):
        out.append(f'<line class="s{i}" x1="{x}" y1="40" x2="{x + 18}" y2="40" stroke-width="2"/>')
        out.append(f'<circle class="f{i}" cx="{x + 9}" cy="40" r="4"/>')
        out.append(f'<text class="ink" x="{x + 24}" y="44">{m}</text>')
        x += 24 + 9 * len(m) + 24
    lo, hi = ylog_ticks[0], ylog_ticks[-1]

    def y_of(v):
        v = min(max(v, lo), hi)
        return top + ph - (math.log10(v) - math.log10(lo)) / (math.log10(hi) - math.log10(lo)) * ph

    for p, link in enumerate(LINKS):
        x0 = left + p * (pw + gap)

        def x_of(d):
            return x0 + 8 + math.log10(d) / 4 * (pw - 16)

        out.append(f'<text class="ink" x="{x0}" y="{top - 8}" style="font-weight:600">{link}</text>')
        for tk in ylog_ticks:
            yy = y_of(tk)
            out.append(f'<line class="grid" x1="{x0}" y1="{yy:.1f}" x2="{x0 + pw}" y2="{yy:.1f}"/>')
            if p == 0:
                out.append(f'<text class="ink2" x="{x0 - 6}" y="{yy + 4:.1f}" text-anchor="end">{fmt(tk)}</text>')
        out.append(f'<line class="axis" x1="{x0}" y1="{top + ph}" x2="{x0 + pw}" y2="{top + ph}"/>')
        for d in DS:
            out.append(f'<text class="ink2" x="{x_of(d):.1f}" y="{top + ph + 16}" text-anchor="middle">'
                       f'{d if d < 1000 else str(d // 1000) + "k"}</text>')
        for i, m in enumerate(METHODS):
            pts = [(x_of(d), y_of(value(link, *data[(link, m, d)])), d, data[(link, m, d)])
                   for d in DS if (link, m, d) in data]
            if not pts:
                continue
            path_d = " ".join(f"{'M' if k == 0 else 'L'}{px:.1f},{py:.1f}" for k, (px, py, _, _) in enumerate(pts))
            out.append(f'<path class="s{i}" d="{path_d}" fill="none" stroke-width="2"/>')
            for px, py, d, v in pts:
                out.append(f'<circle class="f{i}" cx="{px:.1f}" cy="{py:.1f}" r="4" stroke="none">'
                           f"<title>{link}, {m}, lacks {d}: {fmt(value(link, *v))}</title></circle>")
    out.append(f'<text class="ink2" x="{left}" y="{H - 10}">x: ids the receiver lacks, of 100k '
               f'(one peer, entries of 300 B to 2 KiB). y: {ylabel}, log scale. '
               f'Hover a point for its value.</text>')
    out.append("</svg>")
    open(path, "w").write("\n".join(out))


def rtts(link, secs, own):
    return secs / RTT[link]


def own_bytes(link, secs, own):
    return own


chart(os.path.join(OUT, "reconcile-rtts.svg"),
      "Time until both hold everything, in round trips",
      rtts, "round trips (time ÷ RTT, CPU included)", [1, 3, 10, 30, 100, 300, 1000],
      lambda v: f"{v:.0f}" if v >= 1 else f"{v:.1f}")
chart(os.path.join(OUT, "reconcile-bytes.svg"),
      "The reconciliation's own bytes (all but objects and their packets), both ways",
      own_bytes, "bytes", [1e3, 1e4, 1e5, 1e6, 1e7],
      lambda v: {1e3: "1 KB", 1e4: "10 KB", 1e5: "100 KB", 1e6: "1 MB", 1e7: "10 MB"}.get(v, f"{v / 1e3:.0f} KB"))
