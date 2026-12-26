"""For the drives of Apps in the windows (`scripts/apps*.py` of each): people
with a service each, on loopback, each with a home of its own, and
applications' spaces they share. Nothing here touches anybody's own Cardinal.

CARDINAL2_BIN is the service's program, PORTS a block such as 16000-17499.
"""
import json
import os
import re
import socket
import subprocess
import time
from pathlib import Path

# the library: the looks, the applications and what is in the pictures
LIB = Path(__file__).resolve().parents[1]
BIN = os.environ.get("CARDINAL2_BIN", str(LIB.parents[1] / "target/release/cardinal2"))
# the pictures in the recipes, which are not this repository's to give
PHOTOS = Path(os.environ.get("LOOK_PHOTOS", LIB.parents[2] / "looks/photos"))


# ---- The base encoding, and the application interface ----

def encode(v, out=None):
    out = bytearray() if out is None else out

    def varint(n):
        while n > 0x7F:
            out.append(n & 0x7F | 0x80)
            n >>= 7
        out.append(n)
    if isinstance(v, int):
        varint((v << 3) if v >= 0 else (-1 - v) << 3 | 1)
    elif isinstance(v, bytes):
        varint(len(v) << 3 | 2)
        out += v
    elif isinstance(v, str):
        varint(len(v.encode()) << 3 | 3)
        out += v.encode()
    elif isinstance(v, list):
        varint(len(v) << 3 | 4)
        for x in v:
            encode(x, out)
    else:
        varint(len(v) << 3 | 5)
        for k in sorted(v):
            varint(k)
            encode(v[k], out)
    return bytes(out)


def decode(b):
    at = 0

    def varint():
        nonlocal at
        n = shift = 0
        while True:
            c = b[at]
            at += 1
            n |= (c & 0x7F) << shift
            shift += 7
            if c < 0x80:
                return n

    def value():
        nonlocal at
        h = varint()
        t, n = h & 7, h >> 3
        if t < 2:
            return n if t == 0 else -1 - n
        if t < 4:
            at += n
            got = bytes(b[at - n:at])
            return got if t == 2 else got.decode()
        return [value() for _ in range(n)] if t == 4 else {varint(): value() for _ in range(n)}
    return value()


TYPES = ["text", "integer", "boolean", "bytes", "time", "node", "member", "file", "record", "day"]


def document(app):
    """apps/<app>.json, or one a drive made up, as a program encodes it."""
    d = json.loads((LIB / f"apps/{app}.json").read_text()) if isinstance(app, str) else app
    kinds = [{1: k["kind"], 2: k["name"], 3: k["within"],
              5: [{1: f["key"], 2: f["name"], 3: TYPES.index(f["type"]) + 1, **({4: 1} if f.get("list") else {}), **({5: f["choices"]} if f.get("choices") else {})} for f in k["fields"]]} for k in d["kinds"]]
    return d, encode({0: 14, 1: d["name"], 2: d["sentence"], 4: {1: int(d.get("shared", True)), 2: 1}, 5: kinds, 6: d["words"]})


class Program:
    """A program of the scripts' own at a service: it starts the spaces."""

    def __init__(self, person, app):
        self.doc, doc = document(app)
        self.s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.s.settimeout(60)
        self.s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 512 * 1024)
        self.s.connect(str(person.home / "s-apps"))
        said = self.ask({0: 1, 1: "Seed", 2: [doc]})
        self.app = said[4][0]
        if self.app not in said.get(8, []):
            # asked of the person once, and new spaces of it ask nothing then
            self.send({0: 3, 2: True, 3: self.app})
            person.answer()
            r = self.recv()
            assert r.get(3), r
        self.kinds = {k["name"]: k for k in self.doc["kinds"]}

    def send(self, r):
        self.s.send(encode(r))

    def recv(self):
        r = decode(self.s.recv(256 * 1024 + 1))
        assert r[0] == 0, r
        return r

    def ask(self, r):
        self.send(r)
        return self.recv()

    def pages(self, r, after, more):
        out, at = [], 0
        while True:
            got = self.ask({**r, after: at, after + 1: 200})
            out += got.get(2, [])
            if not got.get(more):
                return out
            at = got[more + 1]

    def make(self, space, kind, within=b"\0" * 16, **fields):
        """A `create` of a kind, its fields by their names."""
        k = self.kinds[kind]
        keys = {f["name"]: f["key"] for f in k["fields"]}
        return {0: 32, 1: k["kind"], 2: within, 3: "", 4: {keys[n]: v for n, v in fields.items() if v not in (None, "")}}

    def write(self, space, ops):
        return self.ask({0: 8, 1: space, 2: ops}).get(2, [])

    def things(self, space, kind):
        """Things of a kind as dicts by their fields' names, with `id`."""
        k = self.kinds[kind]
        names = {f["key"]: f["name"] for f in k["fields"]}
        out = []
        for n in self.pages({0: 7, 1: space, 3: k["kind"]}, 5, 4):
            out.append({"id": n[1], "made": n.get(9), **{names[f[1]]: f.get(2, f.get(3)) for f in n.get(5, [])}})
        return out

    def members(self, space):
        return {m.get(2) or m.get(6): m[1] for m in self.pages({0: 6, 1: space}, 2, 3)}


class Window(Program):
    """The person's own window at a service, without a screen: how they have
    the lists of a space stand is told to that alone (D385)."""

    def __init__(self, person):
        self.s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.s.settimeout(60)
        self.s.connect(str(person.home / "s"))
        self.ask({0: 246})

    def space(self, name):
        return next((s[1] for s in self.ask({0: 5}).get(2, []) if s[2] == name), None)

    def stand(self, space):
        """Which way, and the things and the groups of the first kind in their own order."""
        r = self.ask({0: 22, 1: space})
        kind = (r.get(3) or {}).get(1, [{}])[0]
        return r.get(2), kind.get(2, []), (kind.get(3) or [{}])[0].get(2, [])


# ---- People ----

_ports = None


def port():
    global _ports
    lo, hi = map(int, os.environ.get("PORTS", "16000-17499").split("-"))
    _ports = lo + os.getpid() * 37 % (hi - lo) if _ports is None else _ports + 1
    while True:
        try:
            for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
                with socket.socket(socket.AF_INET, kind) as s:
                    s.bind(("127.0.0.1", _ports))
            return _ports
        except OSError:
            _ports = _ports + 1 if _ports < hi else lo


def until(f, what, secs=40):
    end = time.time() + secs
    while time.time() < end:
        got = f()
        if got:
            return got
        time.sleep(0.03)
    raise SystemExit(f"timed out: {what}")


class Person:
    def __init__(self, root, name, also=None):
        """One who begins here; or with `also`, another device of that one,
        or of whoever `also` has type the code that `shown` reads."""
        self.name, self.home, self.port = name, Path(root) / (name + "-also" if also else name), port()
        self.home.mkdir()
        self.env = {**os.environ, "CARDINAL2_HOME": str(self.home), "CARDINAL2_SOCKET": str(self.home / "s"), "HOME": str(self.home),
                    "CARDINAL2_TEST_ROUTER_MAC": "none", "CARDINAL2_TEST_GATEWAY": "127.0.0.1:9",
                    "CARDINAL2_TEST_MDNS_INTERFACE": "127.0.0.1", "ALL_PROXY": "http://127.0.0.1:9"}
        self.log = open(self.home / "log", "wb")
        self.serve()
        if also:
            also(self) if callable(also) else pair(also, self)
        else:
            self.cli("init", "--yes", "--name", name)

    def serve(self):
        self.proc = subprocess.Popen([BIN, "daemon", "--no-discovery", "--no-mount", "--listen", f"127.0.0.1:{self.port}"],
                                     env=self.env, stdout=self.log, stderr=self.log)
        until((self.home / "s-apps").exists, f"{self.name}'s service starts")

    def cli(self, *args):
        r = subprocess.run([BIN, *map(str, args)], env=self.env, capture_output=True, text=True, timeout=40)
        if r.returncode:
            raise SystemExit(f"{self.name} {args}: {r.stdout}{r.stderr}")
        return r.stdout

    def answer(self, *args):
        """Says yes to the one question that waits, as in Cardinal's window."""
        q = until(lambda: next((l for l in self.cli("approve").splitlines() if l[:1].isdigit()), None), f"a question for {self.name}")
        self.cli("approve", q.split(".")[0], *args)
        return q

    def without_files(self):
        """No file is here any more, as on a device they have not come to yet:
        pictures are fetched as soon as they are known of."""
        for f in (self.home / "blobs").rglob("*"):
            if f.is_file():
                f.unlink()

    def stop(self):
        self.proc.terminate()
        try:
            self.proc.wait(10)
        except subprocess.TimeoutExpired:
            self.proc.kill()


def pair(a, b):
    """The device `b`, where nobody is yet, shows a code, and it is typed on `a`."""
    shown(b, lambda code, at: a.cli("pair", code, "--at", f"127.0.0.1:{at}"))


def shown(b, typed):
    """The device `b` shows a code, and `typed` is told it and the port."""
    shows = subprocess.Popen([BIN, "pair"], env=b.env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    said, code, at = "", None, None
    while not (code and at):
        line = shows.stdout.readline()
        assert line, said
        said += line
        code = code or re.search(r"cardinal2 pair ([^\s<-]\S*)", line)
        at = re.search(r"--at \S*:(\d+)", line)
    typed(code[1], at[1])
    shows.wait(60)


def meet(a, b):
    code = a.cli("invite", "--address", f"127.0.0.1:{a.port}", "--name", a.name).strip()
    b.cli("accept", code, "--name", a.name)
    until(lambda: b.name.lower() in a.cli("contacts").lower(), f"{a.name} lists {b.name}")


def share(a, others, app, data, look=None, take=True, by=None):
    """A space of `a`'s with what is in data/<data>.json, shared with others,
    who take it, or are only offered it. Answers the program, which may be the
    one another was made `by`, and the space's handle there."""
    d = json.loads((LIB / f"data/{data}.json").read_text()) if isinstance(data, str) else data
    p = by or Program(a, app)
    space = p.ask({0: 4, 1: p.app, 2: d["name"]})[2]
    for o in others:
        p.send({0: 11, 1: space})
        a.answer("--with", o.name, "--role", "writer")
        p.recv()
        until(lambda: d["name"] in o.cli("apps", "offers"), f"{o.name} is offered it")
        if take:
            o.cli("apps", "join", d["name"])
    who = p.members(space)
    me = next(iter(who.values()))
    if isinstance(look, bytes):
        p.ask({0: 21, 1: space, 2: look})
    elif look:
        p.write(space, [p.make(space, "look", look=(LIB / f"looks/{look}.json").read_text())])
    files = {}
    for n in d["nodes"]:
        fill(p, space, n, who, me, files)
    return p, space


def fill(p, space, n, who, me, files, within=b"\0" * 16):
    kinds = {f["name"]: f["type"] for f in p.kinds[n["kind"]]["fields"]}
    fields = {}
    for name, ty in kinds.items():
        v = n.get(name)
        if ty == "member":
            v = who.get(v, me) if v else None
        if ty == "file" and v:
            if v not in files:
                files[v] = p.ask({0: 9, 1: space, 2: str(PHOTOS / v)})[2]
            v = files[v]
        fields[name] = v
    time.sleep(0.002)  # so that they are in this order by when they were made
    made = p.write(space, [p.make(space, n["kind"], within, **fields)])[0]
    for x in n.get("in", []):
        fill(p, space, x, who, me, files, made)
