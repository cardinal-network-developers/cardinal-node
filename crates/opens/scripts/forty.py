#!/usr/bin/env python3
"""Forty patterns with their pages at once: how long each part takes, what goes to
another device, and what it holds afterwards. Made-up patterns, homes of its own.
forty.py <cardinal2> <keep_all> [how many]

The PDFs are light, and there are only eight. With PHOTOS=<folder> each pattern is
photos of its own, in folders 00, 01 and so on there."""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parents[2]
os.environ["CARDINAL2_BIN"] = BIN = str(Path(sys.argv[1]).resolve())
sys.path.insert(0, str(HERE / "look/scripts"))
import people  # noqa: E402
from people import Person, meet, share  # noqa: E402

TRIAL, KEEP = HERE / "import/trial", str(Path(sys.argv[2]).resolve())
MANY = int(sys.argv[3]) if len(sys.argv) > 3 else 40
KINDS = ["hat", "scarf", "mittens", "whale", "throw", "lace", "folder/jumper", "folder/dishcloth"]


def size(at):
    return sum(f.lstat().st_size for f in Path(at).rglob("*") if f.is_file()) / 1e6


def cpu(p):
    all = Path(f"/proc/{p.proc.pid}/stat").read_text().rsplit(")", 1)[1].split()
    return (int(all[11]) + int(all[12])) / os.sysconf("SC_CLK_TCK")


def memory(p):
    return int(re.search(r"VmHWM:\s+(\d+)", Path(f"/proc/{p.proc.pid}/status").read_text())[1]) / 1e3


def folder_of(root, person):
    """A folder an agent has read: made-up patterns, and the truth of each."""
    folder = root / "Patterns"
    photos = os.environ.get("PHOTOS")
    if photos:
        shutil.copytree(photos, folder)
    else:
        folder.mkdir()
    for n in range(0 if photos else MANY):
        to = folder / f"{n:02}.pdf"
        shutil.copy(TRIAL / f"{KINDS[n % len(KINDS)]}.pdf", to)
        with open(to, "ab") as f:
            f.write(f"\n% {n}\n".encode())
    t = time.time()
    subprocess.run([BIN, "import", "folder", folder, "--for", "Patterns"], env=person.env, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    made = folder / "Cardinal-import"
    print(f"{MANY} patterns of {size(folder) - size(made):.1f} MB got ready in {time.time() - t:.0f} s: {size(made):.1f} MB")
    (made / "results").mkdir(exist_ok=True)
    pages_in_all = 0
    for id, pages, file in re.findall(r"\[source: (.*?)\]\npages: (\d+)(?:\ntext: .*)?\nkey: .*\nfile: (.*)", (made / "sources.txt").read_text()):
        n = int(file[:2])
        text = (TRIAL / f"{KINDS[n % len(KINDS)]}.truth.txt").read_text()
        text = re.sub(r"^name: .*$", f"name: Pattern {n:02}", text, count=1, flags=re.M)
        on = f"1 to {pages}" if pages != "1" else "1"
        pages_in_all += int(pages)
        for page in range(1, int(pages) + 1):
            # a page that is only a picture was typed up
            typed = made / id / f"page-{page:02}.txt"
            if not typed.exists():
                typed.write_text(text)
        (made / f"results/{id}-1.txt").write_text(f"[from: {id}, pages {on}]\n{text}")
    t = time.time()
    said = subprocess.run([BIN, "import", "check", made], env=person.env, capture_output=True, text=True).stdout
    print(f"{pages_in_all} pages; checked in {time.time() - t:.1f} s: {said.strip().splitlines()[-1]}")
    return made


def keep(made, person, root):
    subprocess.run([KEEP, made, root / "shelf"], env=person.env, check=True)


def main():
    root = Path(tempfile.mkdtemp(prefix="forty"))
    ana = ben = None
    try:
        ana, ben = Person(root, "Ana"), Person(root, "Ben")
        meet(ana, ben)
        made = folder_of(root, ana)
        prog, space = share(ana, [ben], "patterns", {"name": "Patterns", "nodes": []})
        before, was = (size(ana.home), size(ben.home)), (cpu(ana), cpu(ben))
        t = time.time()
        keep(made, ana, root)
        print(f"{len(prog.things(space, 'pattern'))} patterns and {len(prog.things(space, 'row'))} rows are there")
        last, still = size(ben.home), time.time()
        while time.time() - still < 6 and time.time() - t < 600:
            now = size(ben.home)
            if abs(now - last) > 0.05:
                last, still = now, time.time()
            time.sleep(0.5)
        print(f"the other device has it after {still - t:.0f} s")
        for p, b4, c in zip((ana, ben), before, was):
            print(f"{p.name}: {size(p.home) - b4:.1f} MB more, {cpu(p) - c:.1f} s of processor, at most {memory(p):.0f} MB of memory")
    finally:
        for p in (ana, ben):
            if p:
                p.stop()
        if not os.environ.get("KEEP"):
            shutil.rmtree(root)


if __name__ == "__main__":
    main()
