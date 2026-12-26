"""Emit histories and the reference evaluator's results as JSON, for the
differential test in differential.rs.

    python3 -B differential.py MODEL_DIR [--scenarios] [--identity N]
        [--honest N] [--web N] [--space N] [--suites N] [--algs N] [--subsets K]
        [--seed S]

MODEL_DIR is core/model. Histories come from model/scenarios.py (every
evaluation a scenario makes is recorded) and from the generators of
model/fuzz.py. Each history is written once, with every entry in insertion
order, followed by the evaluations made on it and their results. An
identity evaluation names the algorithms the device has (`algs`, every one
when null, D211): fuzzer histories are judged by a device with every
algorithm, one with only the base's, and one that also has A2. Nothing
under MODEL_DIR is written.
"""

import collections
import json
import random
import sys

sys.dont_write_bytecode = True


def main(argv):
    model = argv[1]
    sys.path.insert(0, model)
    import world as W  # noqa: E402

    opts = {"--identity": 0, "--honest": 0, "--web": 0, "--space": 0, "--suites": 0,
            "--algs": 0, "--subsets": 2, "--seed": 1}
    scen = "--scenarios" in argv
    for i, a in enumerate(argv):
        if a in opts:
            opts[a] = int(argv[i + 1])

    def tup(v):
        if isinstance(v, (tuple, list, frozenset, set)):
            return [tup(x) for x in v]
        return v

    def entries_json(w):
        out = []
        for x, e in w.entries.items():
            out.append({"id": e.id, "log": e.log, "kind": w._kind[e.log],
                        "parents": list(e.parents), "signer": e.signer,
                        "ops": [tup(op) for op in e.ops], "author": e.author,
                        "head": e.head})
        return out

    def rel(s):
        return sorted((tup(t) for t in s), key=lambda t: json.dumps(t))

    def ident_json(r):
        out = {k: rel(v) for k, v in r.items() if isinstance(v, (set, frozenset))}
        out["frozen"] = bool(r["frozen"])
        out["contested"] = bool(r["contested"])
        out["unjudged"] = bool(r["unjudged"])
        return out

    def space_json(r):
        return {k: (v if isinstance(v, bool) else rel(v)) for k, v in r.items()}

    def suites_json(known, moves):
        return {"known": sorted(known), "moves": moves,
                "replaces": {k: list(v) for k, v in W.REPLACES.items()}}

    worlds = []

    # ------------------------------------------------------- scenarios
    if scen:
        import scenarios as S  # noqa: E402
        current = {}

        orig_ident, orig_sp = W.Builder.ident, W.Builder.sp

        def ident(self, log, ids=None, algs=None):
            r = orig_ident(self, log, ids, algs)
            q = {"type": "identity", "log": log, "n": len(self.w.entries),
                 "ids": sorted(ids) if ids else None,
                 "algs": sorted(algs) if algs is not None else None,
                 "result": ident_json(r)}
            current.setdefault(id(self), (self, []))[1].append(q)
            return r

        def sp(self, space, known=W.KNOWN, moves=True):
            r = orig_sp(self, space, known=known, moves=moves)
            q = {"type": "space", "log": space, "n": len(self.w.entries),
                 "ids": None, "result": space_json(r), **suites_json(known, moves)}
            current.setdefault(id(self), (self, []))[1].append(q)
            return r

        W.Builder.ident, W.Builder.sp = ident, sp
        S.Builder.ident, S.Builder.sp = ident, sp
        for fn in S.SCENARIOS:
            current.clear()
            fn()
            for b, qs in current.values():
                worlds.append({"name": "scenario " + fn.__name__,
                               "entries": entries_json(b.w), "queries": qs})
        W.Builder.ident, W.Builder.sp = orig_ident, orig_sp

    # ---------------------------------------------------------- fuzzer
    import fuzz as F  # noqa: E402

    def identity_queries(b, rng, logs):
        w = b.w
        qs = []
        for log in logs:
            sets = [None] + [sorted(F.closed_subset(w, rng, [log]))
                             for _ in range(opts["--subsets"])]
            for ids in sets:
                for algs in (None, F.LACKS, F.HAS2):
                    r = W.evaluate_identity(
                        w, log, frozenset(ids if ids is not None else w.entries), algs)
                    qs.append({"type": "identity", "log": log, "n": len(w.entries),
                               "ids": ids, "algs": sorted(algs) if algs is not None else None,
                               "result": ident_json(r)})
        return qs

    seed = opts["--seed"]
    for n in range(opts["--identity"]):
        rng = random.Random(f"id{seed}-{n}")
        b = F.identity_history(rng)
        worlds.append({"name": f"identity {seed}-{n}", "entries": entries_json(b.w),
                       "queries": identity_queries(b, rng, ["I"])})
    for n in range(opts["--honest"]):
        rng = random.Random(f"honest{seed}-{n}")
        b = F.honest_identity_history(rng)
        worlds.append({"name": f"honest {seed}-{n}", "entries": entries_json(b.w),
                       "queries": identity_queries(b, rng, ["I"])})
    for n in range(opts["--web"]):
        rng = random.Random(f"web{seed}-{n}")
        b, names = F.guardian_web(rng)
        worlds.append({"name": f"web {seed}-{n}", "entries": entries_json(b.w),
                       "queries": identity_queries(b, rng, list(names))})
    # keys of algorithms a device lacks (D211), with entries a forger wrote
    # claiming a signature of a key of A2 that only a device without A2
    # cannot check
    for n in range(opts["--algs"]):
        rng = random.Random(f"algs{seed}-{n}")
        b = F.alg_history(rng)
        F.check_forged(b, rng, collections.Counter())
        worlds.append({"name": f"algs {seed}-{n}", "entries": entries_json(b.w),
                       "queries": identity_queries(b, rng, ["I", "G1", "G2", "G3"])})
    for n in range(opts["--space"]):
        rng = random.Random(f"space{seed}-{n}")
        b = F.space_history(rng)
        w = b.w
        qs = []
        full = F.space_ids(w)
        for ids in [full] + [sorted(F.closed_subset(w, rng, ["S"]) & set(full))
                             for _ in range(opts["--subsets"])]:
            r = W.evaluate_space(w, "S", ids)
            qs.append({"type": "space", "log": "S", "n": len(w.entries),
                       "ids": sorted(ids), "result": space_json(r)})
        worlds.append({"name": f"space {seed}-{n}", "entries": entries_json(w),
                       "queries": qs})
    # suite moves (D190): every space of a history with an owner who moves
    # and a forger who broke suite 1, with each set of suites a device may
    # have, and with the rules before M1-M4
    for n in range(opts["--suites"]):
        rng = random.Random(f"suites{seed}-{n}")
        b = F.suite_history(rng)
        w = b.w
        qs = []
        spaces = sorted(x for x, e in w.entries.items()
                        if e.log == x and w._kind[x] == "space")
        for x in spaces:
            for known, moves in ((W.KNOWN, True), (frozenset({"1", "2"}), True),
                                 (W.KNOWN, False)):
                ids = [y for y, e in w.entries.items() if e.log == x]
                r = W.evaluate_space(w, x, ids, known=known, moves=moves)
                qs.append({"type": "space", "log": x, "n": len(w.entries),
                           "ids": sorted(ids), "result": space_json(r),
                           **suites_json(known, moves)})
        worlds.append({"name": f"suites {seed}-{n}", "entries": entries_json(w),
                       "queries": qs})

    json.dump({"worlds": worlds}, sys.stdout)


if __name__ == "__main__":
    main(sys.argv)
