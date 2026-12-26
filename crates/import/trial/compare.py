#!/usr/bin/env python3
"""Compares two lists of rows, as `trial rows` prints them: what ought to be, and what came back.

usage: compare.py truth.rows answer.rows
Counts the rows laid out (after repeats), so one wrong row in a repeat of five counts five times.
"""
import difflib, re, sys

def rows(path):
    out = []
    for line in open(path, encoding="utf-8"):
        parts = line.rstrip("\n").split("\t")
        if parts[0] in ("row", "ingredient", "step"):
            out.append(dict(p.split("=", 1) for p in parts[1:] if "=" in p))
    return out

def plain(s):
    s = s.lower().translate(str.maketrans({"“": '"', "”": '"', "’": "'", "–": "-", "—": "-"}))
    s = {"rs": "right side", "ws": "wrong side"}.get(s.strip(), s)
    s = re.sub(r"until the \w+ measures", "until it measures", s)
    # a line of a chart is said in many ways
    chart = re.search(r"row (\d+) of (the )?chart|chart,? row (\d+)", s)
    s = f"chart row {chart[1] or chart[3]}" if chart else s
    return re.sub(r"[\s.]+", " ", s).strip()

def key(r):
    # A repeat's name says how often: that must agree too.
    said = r.get("words") or r.get("text") or r.get("what") or ""
    times = tuple(re.findall(r"epeat (\d+) of (\d+)", r.get("repeat", "")))
    return plain(said), times, "until" in r

def main():
    want, got = rows(sys.argv[1]), rows(sys.argv[2])
    a, b = [key(r) for r in want], [key(r) for r in got]
    right = wrong = missing = extra = 0
    small = {}
    for what, i1, i2, j1, j2 in difflib.SequenceMatcher(None, a, b, False).get_opcodes():
        if what == "equal":
            right += i2 - i1
            for x, y in zip(want[i1:i2], got[j1:j2]):
                for f in ("name", "count", "side", "page", "note"):
                    if plain(x.get(f, "")) != plain(y.get(f, "")):
                        k = (f, x.get(f), y.get(f), x.get("words", "")[:40])
                        small[k] = small.get(k, 0) + 1
        else:
            n, m = i2 - i1, j2 - j1
            wrong += min(n, m); missing += max(0, n - m); extra += max(0, m - n)
            for x in a[i1:i2]: print("  -", x)
            for x in b[j1:j2]: print("  +", x)
    print(f"ROWS {len(want)}: right {right}, wrong {wrong}, missing {missing}, extra {extra}")
    for (f, x, y, w), n in small.items():
        print(f"  {n}x {f}: {x!r} came as {y!r} [{w}]")

main()
