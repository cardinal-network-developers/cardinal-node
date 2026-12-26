#!/usr/bin/env python3
"""Pictures of screens, from what the library answers and nothing else.

usage: draw.py <screen program> <asks.json> <folder>

asks.json is a list of what `screen` is asked, each with "file", the name of
its picture, and "pictures", which gives a path for each file named in it.
Words are measured with the fonts of this crate. Needs Pillow and Chromium.
"""
import html, json, os, subprocess, sys, tempfile
from functools import lru_cache
from PIL import ImageFont

FONTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "fonts")
FILES = {"Inter": "Inter", "Fraunces": "Fraunces", "Nunito": "Nunito", "Bricolage": "Bricolage",
         "Bricolage Grotesque": "Bricolage", "Caveat": "Caveat", "Source Serif": "SourceSerif",
         "Source Serif 4": "SourceSerif"}

def path(family, italic):
    if family not in FILES: sys.exit(f"no font for {family}")
    f = os.path.join(FONTS, FILES[family] + ("-Italic" if italic else "") + ".ttf")
    return f if os.path.exists(f) else os.path.join(FONTS, FILES[family] + ".ttf")

@lru_cache(None)
def font(family, weight, italic, size):
    f = ImageFont.truetype(path(family, italic), 100)
    axes = f.get_variation_axes()
    def at(a):
        name = a["name"].decode() if isinstance(a["name"], bytes) else a["name"]
        if "eight" in name: return max(a["minimum"], min(a["maximum"], weight))
        if "ptical" in name: return max(a["minimum"], min(a["maximum"], size))
        return a["default"]
    f.set_variation_by_axes([at(a) for a in axes])
    return f

@lru_cache(None)
def long(family, weight, italic, size, space, text):
    return font(family, weight, italic, size).getlength(text) * size / 100 + space * len(text)

def size(w, wide):
    f = w["font"]
    is_ = lambda t: long(f["family"], f["weight"], f["italic"], f["size"], f["space"], t)
    lines = 0
    most = longest = 0
    for para in w["text"].split("\n"):
        words = para.split(" ")
        longest = max([longest] + [is_(x) for x in words])
        if wide is None or is_(para) <= wide:
            lines += 1; most = max(most, is_(para)); continue
        at = ""
        for x in words:
            new = f"{at} {x}" if at else x
            if at and is_(new) > wide:
                lines += 1; most = max(most, is_(at)); at = x
            else: at = new
        lines += 1; most = max(most, is_(at))
    if w["lines"]: lines = min(lines, w["lines"])
    up = lambda x: int(x) + 1
    return up(most), up(longest), round(lines * f["line"]), round(f["line"] / 2 + f["size"] * 0.35)

def rgba(c): return f"rgba({c >> 16 & 255},{c >> 8 & 255},{c & 255},{(c >> 24) / 255:.3f})"

def draw(n, pictures, down=0):
    a, what, out = n["at"], n["is"], []
    kind = what if isinstance(what, str) else next(iter(what))
    it = {} if isinstance(what, str) else what[kind]
    s = f"left:{a['x']}px;top:{a['y']}px;width:{a['w']}px;height:{a['h']}px;"
    if n["fill"] is not None: s += f"background:{rgba(n['fill'])};"
    if n["corner"]: s += f"border-radius:{n['corner']}px;overflow:hidden;"
    if n["lift"]: s += "box-shadow:0 1px 2px #0002,0 6px 22px #0002;"
    if n["fade"] < 1: s += f"opacity:{n['fade']};"
    if l := n["line"]:
        c = f"{l['width']}px solid {rgba(l['colour'])}"
        s += {"Below": f"border-bottom:{c};", "Above": f"border-top:{c};", "Left": f"border-left:{c};", "Around": f"border:{c};"}[l["side"]]
    if n["top"] and down and n["fill"] is not None:  # its colour goes on under the window's bar
        s += f"box-shadow:0 -{down}px 0 {rgba(n['fill'])};"
    top, right, bottom, left = n["pad"]
    w, h = a["w"] - left - right, a["h"] - top - bottom
    put = f"position:absolute;left:{left}px;top:{top}px;"
    if kind == "Box":
        if b := it["behind"]: out.append(f'<img src="{pictures.get(b["file"], "")}" style="{put}width:{a["w"]}px;height:{a["h"]}px;object-fit:cover">')
        out += [draw(k, pictures, down) for k in it["boxes"]]
    elif kind == "Picture":
        r = "border-radius:50%;" if it["round"] else ""
        out.append(f'<img src="{pictures.get(it["file"], "")}" style="{put}width:{w}px;height:{h}px;object-fit:cover;object-position:top;{r}">')
    elif kind == "Words":
        f = it["font"]
        clamp = f"display:-webkit-box;-webkit-box-orient:vertical;-webkit-line-clamp:{it['lines']};overflow:hidden;" if it["lines"] else ""
        out.append(f'<div style="{put}width:{w + 1}px;font:{"italic " if f["italic"] else ""}{f["weight"]} {f["size"]}px/{f["line"]}px \'{f["family"]}\';letter-spacing:{f["space"]}px;color:{rgba(it["colour"])};white-space:pre-wrap;{"text-align:center;" if it["centre"] else ""}{"text-decoration:line-through;" if it["strike"] else ""}{clamp}">{html.escape(it["text"])}</div>')
    elif kind == "Faces":
        z = it["size"]
        for i, f in enumerate(it["faces"]):
            out.append(f'<div style="position:absolute;left:{left + i * it["step"]}px;top:{top}px;width:{z}px;height:{z}px;border-radius:50%;background:{rgba(f["fill"])};color:{rgba(f["ink"])};box-shadow:0 0 0 2px {rgba(it["ring"])};text-align:center;font:600 {z * .45}px/{z}px Inter">{html.escape(f["letter"])}</div>')
    elif kind == "Tick":
        z = it["size"]
        mark = f'<svg viewBox="0 0 24 24" fill="none" stroke="{rgba(it["mark"])}" stroke-width="3.4" stroke-linecap="round" stroke-linejoin="round"><path d="M5.5 12.5l4.2 4.2 8.8-9.2"/></svg>' if it["on"] else ""
        fill = f"background:{rgba(it['fill'])};" if it["on"] else f"border:{max(2, z / 14)}px solid {rgba(it['edge'])};"
        out.append(f'<div style="{put}box-sizing:border-box;width:{z}px;height:{z}px;border-radius:{it["corner"]}px;{fill}">{mark}</div>')
    elif kind == "Bar":
        out.append(f'<div style="{put}width:{w}px;height:{it["high"]}px;border-radius:9px;background:{rgba(it["back"])};overflow:hidden"><div style="width:{it["part"] * 100}%;height:100%;border-radius:9px;background:{rgba(it["fill"])}"></div></div>')
    elif kind == "Ring":
        z, r = it["size"], 42
        out.append(f'<svg viewBox="0 0 100 100" style="{put}width:{z}px;height:{z}px" fill="none" stroke-width="13"><circle cx="50" cy="50" r="{r}" stroke="{rgba(it["back"])}"/><circle cx="50" cy="50" r="{r}" stroke="{rgba(it["fill"])}" stroke-dasharray="{it["part"] * 264} 264" stroke-linecap="round" transform="rotate(-90 50 50)"/></svg>')
    elif kind == "Arrow":
        z = it["size"]
        d = "M5 9l7 7 7-7" if it["open"] else "M9 5l7 7-7 7"
        out.append(f'<svg viewBox="0 0 24 24" fill="none" stroke="{rgba(it["colour"])}" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round" style="{put}width:{z}px;height:{z}px"><path d="{d}"/></svg>')
    return f'<div class="b" style="{s}">{"".join(out)}</div>'

def main():
    program, asks, folder = sys.argv[1:]
    os.makedirs(folder, exist_ok=True)
    faces = "".join(f"@font-face{{font-family:'{n}';src:url('file://{path(n, i)}');font-weight:100 1000;font-style:{'italic' if i else 'normal'}}}" for n in FILES for i in ([0, 1] if n.startswith("Source") else [0]))
    for a in json.load(open(asks)):
        p = subprocess.Popen([program], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        def tell(x): p.stdin.write(json.dumps(x) + "\n"); p.stdin.flush()
        tell({k: v for k, v in a.items() if k not in ("file", "pictures")})
        while isinstance(got := json.loads(p.stdout.readline()), list):
            tell([size(w, wide) for w, wide in got])
        p.wait()
        down, t = got["down"], got["theme"]
        high = a.get("shot") or a["height"]
        left, right = map(rgba, got["corners"])
        icon = lambda c, d, at: f'<svg viewBox="0 0 24 24" fill="none" stroke="{c}" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" style="position:absolute;top:14px;{at}:16px;width:24px;height:24px"><path d="{d}"/></svg>'
        bar = icon(left, "M15 5l-7 7 7 7", "left") + icon(right, "M12 5v.01M12 12v.01M12 19v.01", "right")
        page = f'<!doctype html><meta charset=utf-8><style>{faces}*{{margin:0}}body{{background:{rgba(got["paper"])};overflow:hidden;position:relative;width:{a["width"]}px;height:{high}px}}.b{{position:absolute;box-sizing:border-box}}.b.b>.b{{margin:0}}</style><body><div style="position:absolute;top:{down}px;left:0">{draw(got["root"], a["pictures"], down)}</div>{bar}'
        out = os.path.join(os.path.abspath(folder), a["file"])
        open(out + ".html", "w").write(page)
        with tempfile.TemporaryDirectory(dir=folder) as d:
            subprocess.run(["chromium", "--headless", "--disable-gpu", "--hide-scrollbars", "--allow-file-access-from-files", f"--user-data-dir={os.path.abspath(d)}",
                            f"--window-size={a['width']},{high}", f"--screenshot={out}.png", f"file://{out}.html"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
        os.remove(out + ".html")
        print(a["file"], got["root"]["at"]["h"], "cut" if got["cut"] else "")

main()
