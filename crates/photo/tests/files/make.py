#!/usr/bin/env python3
"""Makes the files here: photos nobody took, with all that phones write into
theirs. Of four colours, red and green over blue and white, and lying on their
side with the note to turn them (6). Needs Pillow and, for the HEIC
and the AVIF, ffmpeg and ImageMagick.
"""
import io, os, struct, subprocess, sys, tempfile, zlib
from PIL import Image, ImageCms, PngImagePlugin

HERE = os.path.dirname(os.path.abspath(__file__))
SEEN = (96, 64)
XMP = b'<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf>XMP at home, Made-up 9</rdf></x:xmpmeta>'
ICC = ImageCms.ImageCmsProfile(ImageCms.createProfile("sRGB")).tobytes()


def picture(w=SEEN[0], h=SEEN[1]):
    im = Image.new("RGB", (w, h), (255, 255, 255))
    im.paste((220, 30, 30), (0, 0, w // 2, h // 2))
    im.paste((30, 160, 60), (w // 2, 0, w, h // 2))
    im.paste((30, 60, 220), (0, h // 2, w // 2, h))
    return im


def on_its_side(im):
    # 6: turned a quarter to the right to be seen
    return im.transpose(Image.Transpose.ROTATE_90)


def jpeg(im, **more):
    f = io.BytesIO()
    im.save(f, "JPEG", quality=90, subsampling=0, **more)
    return f.getvalue()


def exif(up=6):
    """TIFF: what, where and when, and a small picture of more than is in the large one."""
    small = jpeg(picture(24, 16), comment=b"THUMBNAIL")
    text = lambda s: s.encode() + b"\0"
    rational = lambda *n: b"".join(struct.pack(">II", a, b) for a, b in n)
    gps = [
        (1, 2, 2, b"N\0\0\0"),
        (2, 5, 3, rational((47, 1), (22, 1), (3684, 100))),
        (3, 2, 2, b"E\0\0\0"),
        (4, 5, 3, rational((8, 1), (32, 1), (3012, 100))),
        (29, 2, 11, text("2026:12:24")),
    ]
    first = [
        (0x010E, 2, 13, text("GPS says home")),
        (0x010F, 2, 8, text("Made-up")),
        (0x0110, 2, 10, text("Made-up 9")),
        (0x0112, 3, 1, struct.pack(">HH", up, 0)),
        (0x0132, 2, 20, text("2026:12:24 07:12:44")),
        (0x8825, 4, 1, None),
    ]
    second = [(0x0103, 3, 1, struct.pack(">HH", 6, 0)), (0x0201, 4, 1, None), (0x0202, 4, 1, struct.pack(">I", len(small)))]
    size = lambda d: 2 + 12 * len(d) + 4 + sum(len(v) + len(v) % 2 for *_, v in d if v and len(v) > 4)
    a, b, c = 8, 8 + size(first), 8 + size(first) + size(gps)
    d = c + size(second)
    points = {0x8825: b, 0x0201: d}

    def ifd(entries, at, then):
        head, more = struct.pack(">H", len(entries)), b""
        beyond = at + 2 + 12 * len(entries) + 4
        for tag, kind, many, v in entries:
            v = struct.pack(">I", points[tag]) if v is None else v
            if len(v) > 4:
                place = struct.pack(">I", beyond + len(more))
                more += v + b"\0" * (len(v) % 2)
                v = place
            head += struct.pack(">HHI", tag, kind, many) + v.ljust(4, b"\0")
        return head + struct.pack(">I", then) + more

    return b"MM\0*" + struct.pack(">I", a) + ifd(first, a, c) + ifd(gps, b, 0) + ifd(second, c, 0) + small


def segment(marker, body):
    return bytes([0xFF, marker]) + struct.pack(">H", len(body) + 2) + body


def photo_jpg():
    b = jpeg(on_its_side(picture()), icc_profile=ICC, comment=b"a comment from home")
    assert b[2:4] == b"\xff\xe0"
    jfif = 4 + struct.unpack(">H", b[4:6])[0]
    more = (
        segment(0xE1, b"Exif\0\0" + exif())
        + segment(0xE1, b"http://ns.adobe.com/xap/1.0/\0" + XMP)
        + segment(0xE2, b"MPF\0MM\0*\0\0\0\x08 a second picture, at home")
        + segment(0xED, b"Photoshop 3.0\0 a caption, at home")
    )
    return b[:jfif] + more + b[jfif:] + b"\0\0\0\x18ftypmp42 a few seconds of film, at home"


def photo_png():
    info = PngImagePlugin.PngInfo()
    info.add_text("Comment", "a comment from home")
    info.add_itxt("XML:com.adobe.xmp", XMP.decode())
    info.add(b"tIME", struct.pack(">HBBBBB", 2026, 12, 24, 7, 12, 44))
    f = io.BytesIO()
    on_its_side(picture()).save(f, "PNG", pnginfo=info, icc_profile=ICC, dpi=(300, 300), exif=b"Exif\0\0" + exif())
    return f.getvalue()


def photo_webp():
    f = io.BytesIO()
    on_its_side(picture()).save(f, "WEBP", quality=90, icc_profile=ICC, exif=b"Exif\0\0" + exif(), xmp=XMP)
    return f.getvalue()


def two():
    return picture(48, 32), picture(48, 32).transpose(Image.Transpose.ROTATE_180)


def moves_webp():
    a, b = two()
    f = io.BytesIO()
    a.save(f, "WEBP", save_all=True, append_images=[b], duration=300, loop=0, lossless=True, exif=b"Exif\0\0" + exif(1), xmp=XMP)
    return f.getvalue()


def moves_gif():
    a, b = two()
    f = io.BytesIO()
    a.save(f, "GIF", save_all=True, append_images=[b], duration=300, loop=0, comment=b"a comment from home")
    b = f.getvalue()
    xmp = b"\x21\xff\x0bXMP DataXMP" + XMP + b"\x01" + bytes(range(255, -1, -1)) + b"\0"
    at = 13 + (3 << ((b[10] & 7) + 1) if b[10] & 0x80 else 0)
    return b[:at] + xmp + b[at:]


def photo_heic():
    """A still of HEVC in its box, as an iPhone writes one: the note to turn it is the box's (irot)."""
    with tempfile.TemporaryDirectory() as d:
        on_its_side(picture()).save(f"{d}/a.png")
        run = ["ffmpeg", "-v", "error", "-y", "-i", f"{d}/a.png", "-frames:v", "1", "-pix_fmt", "yuv420p", "-c:v", "libx265"]
        subprocess.run(run + ["-x265-params", "log-level=none:info=0", "-tag:v", "hvc1", f"{d}/a.mp4"], check=True)
        mp4 = open(f"{d}/a.mp4", "rb").read()
    at = mp4.index(b"hvcC") - 4
    hvcc = mp4[at : at + struct.unpack(">I", mp4[at : at + 4])[0]]
    at = mp4.index(b"mdat") - 4
    still = mp4[at + 8 : at + struct.unpack(">I", mp4[at : at + 4])[0]]
    box = lambda name, body: struct.pack(">I", len(body) + 8) + name + body
    full = lambda name, body, v=0, flags=0: box(name, struct.pack(">I", v << 24 | flags) + body)
    notes = struct.pack(">I", 6) + b"Exif\0\0" + exif()
    w, h = SEEN[1], SEEN[0]
    props = box(b"ipco", hvcc + full(b"ispe", struct.pack(">II", w, h)) + box(b"irot", b"\x03"))
    props += full(b"ipma", struct.pack(">IHB", 1, 1, 3) + b"\x81\x02\x83")
    infe = lambda n, kind, flags=0: full(b"infe", struct.pack(">HH", n, 0) + kind + b"\0", 2, flags)

    def meta(base):
        iloc = b"".join(struct.pack(">HHHII", n, 0, 1, base + off, long) for n, off, long in [(1, 0, len(still)), (2, len(still), len(notes))])
        return full(
            b"meta",
            full(b"hdlr", b"\0" * 4 + b"pict" + b"\0" * 13)
            + full(b"pitm", struct.pack(">H", 1))
            + full(b"iloc", b"\x44\x00" + struct.pack(">H", 2) + iloc)
            + full(b"iinf", struct.pack(">H", 2) + infe(1, b"hvc1") + infe(2, b"Exif", 1))
            + full(b"iref", box(b"cdsc", struct.pack(">HHH", 2, 1, 1)))
            + box(b"iprp", props),
        )

    ftyp = box(b"ftyp", b"heic\0\0\0\0mif1heic")
    base = len(ftyp) + len(meta(0)) + 8
    return ftyp + meta(base) + box(b"mdat", still + notes)


def photo_avif():
    """Upright: Pillow of our age has no AVIF, and ImageMagick keeps the notes."""
    b = jpeg(picture(), exif=b"Exif\0\0" + exif(1))
    return subprocess.run(["convert", "jpeg:-", "-quality", "90", "avif:-"], input=b, capture_output=True, check=True).stdout


all_ = {"photo.avif": photo_avif, "photo.jpg": photo_jpg, "photo.png": photo_png, "photo.webp": photo_webp, "moves.webp": moves_webp, "moves.gif": moves_gif, "photo.heic": photo_heic}
for name, made in all_.items():
    b = made()
    open(os.path.join(HERE, name), "wb").write(b)
    print(name, len(b))
