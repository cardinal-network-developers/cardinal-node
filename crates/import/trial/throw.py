#!/usr/bin/env python3
"""Writes throw.html: a pattern made up here, with sections side by side."""
W, H, Z = 19, 12, 17
g = []
for r in range(1, H + 1):
    y = (H - r) * Z
    for c in range(1, W + 1):
        x = (W - c) * Z + 22
        mark = "&#8211;" if c in (1, 2, 18, 19) else ""
        g.append(f'<rect x="{x}" y="{y}" width="{Z}" height="{Z}" fill="#fff" stroke="#555" stroke-width=".7"/>')
        n = (r + 1) // 2 - 1
        if r in (1, 3, 5, 7, 9):
            # p2, k(5-n), k2tog, yo, k(1+2n), yo, ssk, k(5-n), p2: seen from the front, right to left
            a = 2 + 5 - n
            place = {a + 1: "/", a + 2: "o", a + 2 + 1 + 2 * n + 1: "o", a + 2 + 1 + 2 * n + 2: "\\"}
            mark = place.get(c, mark)
        if mark:
            g.append(f'<text x="{x + Z / 2}" y="{y + 13}" text-anchor="middle" font-size="13">{mark}</text>')
    g.append(f'<text x="{W * Z + 26 if r % 2 else 4}" y="{y + 12}" font-size="10">{r}</text>')
chart = f'<svg width="{W * Z + 46}" height="{H * Z + 4}" font-family="sans-serif">{"".join(g)}</svg>'
open("throw.html", "w").write(f"""<!doctype html><meta charset=utf-8><style>
@page{{size:A4;margin:14mm}}body{{font:11.5px/1.38 Georgia,serif;color:#222}}h1{{font:300 44px Georgia;color:#2c6a74;margin:0 0 4px}}
h2{{font:700 13.5px sans-serif;color:#2c6a74;margin:10px 0 2px}}p{{margin:0 0 2px;padding-left:12px;text-indent:-12px}}.c{{columns:3;column-gap:22px}}.k{{border:1px solid #444;padding:5px 9px;display:inline-block;font:11px sans-serif}}
.pic{{height:300px;background:repeating-linear-gradient(90deg,#8fb8b2 0 9px,#7ba8a3 9px 11px,#9cc3bd 11px 40px,#6d9a95 40px 44px);border-radius:3px;margin:8px 0}}.new{{break-before:page}}</style>
<h1>Boathouse Throw</h1><i>A light blanket in four easy stitches, for the end of a wooden bench.</i>
<div class=pic></div>
<div class=c>
<h2>Size</h2><p>About 80 cm wide and 122 cm long.</p>
<h2>Materials</h2><p>• Any DK yarn: 7 balls of 50 g / 120 m, sea green</p><p>• 4 mm circular needle, 80 cm long</p><p>• 10 stitch markers (optional)</p>
<h2>Gauge</h2><p>22 sts and 30 rows = 10 cm in Fern, blocked.</p>
<h2>Abbreviation</h2><p><b>Slip, slip, knit (ssk):</b> Slip 2 sts one at a time as if to knit, then knit them tog.</p>
<h2>Stitch patterns</h2>
<p><b>Ribbed Edge</b> (odd number of sts)</p><p><b>Row 1 (RS):</b> K1, *p1, k1; rep from * to end.</p><p><b>Row 2:</b> P1, *k1, p1; rep from * to end.</p><p>Rep Rows 1 and 2 for pat.</p>
<br><p><b>Fern</b> (multiple of 5 sts + 2)</p><p><i>Note: Worked over 27 sts at the sides and 37 sts in the middle. Use the first number for the sides, the number in ( ) for the middle.</i></p>
<p><b>Row 1 (RS):</b> K1, [yo, ssk, k3] 5 (7) times, k1.</p><p><b>Row 2 and all WS rows:</b> Purl.</p><p><b>Row 3:</b> K1, [k1, yo, ssk, k2] 5 (7) times, k1.</p><p><b>Row 5:</b> K1, [k2, yo, ssk, k1] 5 (7) times, k1.</p><p><b>Row 7:</b> Rep Row 3.</p><p><b>Row 8:</b> Purl.</p><p>Rep Rows 1–8 for pat.</p>
<br><p><b>Rope Ladder</b> (9 sts)</p><p><b>Row 1 (RS):</b> P1, k2, yo, sk2p, yo, k2, p1.</p><p><b>Rows 2 and 4:</b> K1, p7, k1.</p><p><b>Row 3:</b> P1, k7, p1.</p><p>Rep Rows 1–4 for pat.</p>
</div>
<div class="c new">
<p><b>Leaf Panel</b> (19 sts)</p><p><i>Note: There is a chart for those who prefer one.</i></p>
<p><b>Row 1 (RS):</b> P2, k5, k2tog, yo, k1, yo, ssk, k5, p2.</p><p><b>Row 2 and all WS rows:</b> K2, p15, k2.</p><p><b>Row 3:</b> P2, k4, k2tog, yo, k3, yo, ssk, k4, p2.</p><p><b>Row 5:</b> P2, k3, k2tog, yo, k5, yo, ssk, k3, p2.</p><p><b>Row 7:</b> P2, k2, k2tog, yo, k7, yo, ssk, k2, p2.</p><p><b>Row 9:</b> P2, k1, k2tog, yo, k9, yo, ssk, k1, p2.</p><p><b>Row 11:</b> P2, k15, p2.</p><p>Rep Rows 1–12 for pat.</p>
<h2>Order of the patterns</h2><p>They are worked across each row in this order:</p><p>Ribbed Edge (5 sts)</p><p>Side Fern (27 sts)</p><p>Rope Ladder (9 sts)</p><p>Leaf Panel (19 sts)</p><p>Rope Ladder (9 sts)</p><p>Middle Fern (37 sts)</p><p>Rope Ladder (9 sts)</p><p>Leaf Panel (19 sts)</p><p>Rope Ladder (9 sts)</p><p>Side Fern (27 sts)</p><p>Ribbed Edge (5 sts)</p>
<h2>Throw</h2><p>Cast on 175 sts.</p><p>Work 8 rows in Ribbed Edge.</p>
<p><b>Next row (RS):</b> Working Row 1 of each pat, work across in the order given.</p><p>Go on in this way until the throw measures about 120 cm, ending with a row that has Row 12 of the Leaf Panel in it.</p><p>Work 8 rows in Ribbed Edge.</p><p>Bind off in pat.</p>
<h2>Finishing</h2><p>Weave in ends. Block to size.</p>
</div><br>{chart}<br><b style="font:700 11px sans-serif">LEAF PANEL</b><br><br>
<div class=k><b>KEY</b><br>empty: k on RS, p on WS<br>&#8211; p on RS, k on WS<br>o yo<br>/ k2tog<br>\\ ssk</div>""")
