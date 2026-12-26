//! The picture of a card (`basics/card.md`, "The picture"): a JPEG or PNG
//! file with nothing in it but what it takes to draw it.
//!
//! A photo straight from a phone says where and when it was taken, on what
//! device, and often holds a smaller copy of itself from before it was cut.
//! [`clean`] writes such a file again with only the parts that draw it, so
//! nothing else is ever sent, whatever a window gave; [`read`] takes from a
//! contact only a file [`clean`] would leave as it is. Neither decodes the
//! picture: what is drawn is as it was.

/// The bytes every picture is sent as: the file, then zeros up to this. All
/// of them are of one length, and too short to be cut in two (`blobs.md`,
/// "Chunking"), so that whoever stores sealed pieces for two contacts of
/// one person cannot tell by their sizes that it was one picture.
pub const SENT_BYTES: usize = 16 * 1024;

/// The most pixels either way.
pub const MOST_SIDE: u32 = 512;

/// The most scans of a JPEG: a decoder goes over the whole picture for each.
const MOST_SCANS: usize = 100;

/// What kind of file a picture is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// JPEG.
    Jpeg,
    /// PNG.
    Png,
}

/// A picture with nothing in it but what draws it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Clean {
    /// Its kind.
    pub kind: Kind,
    /// The file.
    pub bytes: Vec<u8>,
    /// Pixels across.
    pub width: u32,
    /// Pixels down.
    pub height: u32,
    /// How many of the bytes given were the picture: what came after its
    /// end is left out.
    used: usize,
}

const DAMAGED: &str = "that picture is damaged";
const NOT_ONE: &str = "that is not a JPEG or PNG picture";
const COLOURS: &str = "that picture's colours are kept in a way few programs can show: save it \
                       again as an ordinary JPEG or PNG";
const TURNED: &str = "that photo is stored lying on its side or in a mirror, with a note that \
                      says how to turn it: turn it and save it again";

/// `bytes`, a picture file, written again with only what draws it. Says in
/// plain words why not, where it cannot be.
pub fn clean(bytes: &[u8]) -> Result<Clean, String> {
    let done = if bytes.starts_with(&[0xff, 0xd8, 0xff]) {
        jpeg(bytes)
    } else if bytes.starts_with(PNG) {
        png(bytes)
    } else {
        Err(NOT_ONE)
    };
    done.map_err(str::to_owned)
}

/// A person's picture as it is sent: cleaned, within the limits, and
/// filled up to [`SENT_BYTES`]. Or says why it cannot be.
pub fn to_send(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let c = clean(bytes)?;
    if c.width > MOST_SIDE || c.height > MOST_SIDE {
        return Err(format!(
            "that picture is {} by {}, and one your contacts see is at most {MOST_SIDE} by \
             {MOST_SIDE}: make it smaller",
            c.width, c.height
        ));
    }
    let mut out = c.bytes;
    if out.len() > SENT_BYTES {
        return Err(format!(
            "that picture takes {} KB, and one your contacts see takes at most {}: make it \
             smaller, or save it as a JPEG of a lower quality",
            out.len().div_ceil(1024),
            SENT_BYTES / 1024
        ));
    }
    out.resize(SENT_BYTES, 0);
    Ok(out)
}

/// The picture in what a contact sent: `None` for anything [`to_send`] would
/// not have made.
pub fn read(sent: &[u8]) -> Option<(Kind, &[u8])> {
    if sent.len() != SENT_BYTES {
        return None;
    }
    let c = clean(sent).ok()?;
    let (file, rest) = sent.split_at(c.used);
    let as_sent = c.bytes == file
        && c.width <= MOST_SIDE
        && c.height <= MOST_SIDE
        && rest.iter().all(|b| *b == 0);
    as_sent.then_some((c.kind, file))
}

fn be16(b: &[u8], at: usize) -> Option<usize> {
    let s = b.get(at..at.checked_add(2)?)?;
    Some(usize::from(u16::from_be_bytes([s[0], s[1]])))
}

fn be32(b: &[u8], at: usize) -> Option<u32> {
    let s = b.get(at..at.checked_add(4)?)?;
    Some(u32::from_be_bytes(s.try_into().ok()?))
}

/// The frame of a JPEG: its size, and the ids of its components.
struct Frame {
    width: u32,
    height: u32,
    components: Vec<u8>,
}

fn jpeg(b: &[u8]) -> Result<Clean, &'static str> {
    let mut out = vec![0xff, 0xd8];
    let mut at = 2;
    let mut frame: Option<Frame> = None;
    let mut scans = 0;
    let mut as_stored_colours = false;
    loop {
        if b.get(at) != Some(&0xff) {
            return Err(DAMAGED);
        }
        // any number of 0xff may fill up before a marker
        while b.get(at) == Some(&0xff) {
            at += 1;
        }
        let marker = *b.get(at).ok_or(DAMAGED)?;
        at += 1;
        if marker == 0xd9 {
            let f = frame.filter(|_| scans > 0).ok_or(DAMAGED)?;
            if as_stored_colours && f.components.len() == 3 {
                return Err(COLOURS);
            }
            out.extend_from_slice(&[0xff, 0xd9]);
            return Ok(Clean {
                kind: Kind::Jpeg,
                bytes: out,
                width: f.width,
                height: f.height,
                used: at,
            });
        }
        // no other marker without a length belongs here
        if marker < 0xc0 || (0xd0..=0xd8).contains(&marker) {
            return Err(DAMAGED);
        }
        let len = be16(b, at).filter(|l| *l >= 2).ok_or(DAMAGED)?;
        let body = b.get(at + 2..at + len).ok_or(DAMAGED)?;
        at += len;
        match marker {
            // quantization and Huffman tables, and the restart interval
            0xdb if quantization_ok(body) => {}
            0xc4 if huffman_ok(body) => {}
            0xdd if body.len() == 2 => {}
            // baseline, and progressive
            0xc0 | 0xc2 if frame.is_none() => frame = Some(frame_of(body)?),
            0xda => {
                scans += 1;
                let f = frame.as_ref().ok_or(DAMAGED)?;
                if !scan_ok(body, f) || scans > MOST_SCANS {
                    return Err(DAMAGED);
                }
            }
            // what an application keeps: read for what drawing needs, and
            // left out, as a comment is
            0xe0..=0xef | 0xfe => {
                if marker == 0xe1 && body.starts_with(b"Exif\0\0") && turned(&body[6..]) {
                    return Err(TURNED);
                }
                if marker == 0xee && body.starts_with(b"Adobe") && body.get(11) == Some(&0) {
                    as_stored_colours = true;
                }
                continue;
            }
            0xdb | 0xc4 | 0xdd | 0xc0 | 0xc2 => return Err(DAMAGED),
            _ => return Err(COLOURS),
        }
        out.extend_from_slice(&[0xff, marker]);
        out.extend_from_slice(&(len as u16).to_be_bytes());
        out.extend_from_slice(body);
        if marker == 0xda {
            // the scan itself: up to a marker that is no restart, with the
            // 0xff that fill up before one left out
            loop {
                let x = *b.get(at).ok_or(DAMAGED)?;
                if x != 0xff {
                    out.push(x);
                    at += 1;
                    continue;
                }
                match *b.get(at + 1).ok_or(DAMAGED)? {
                    0xff => at += 1,
                    y if y == 0 || (0xd0..=0xd7).contains(&y) => {
                        out.extend_from_slice(&[0xff, y]);
                        at += 2;
                    }
                    _ => break,
                }
            }
        }
    }
}

fn quantization_ok(mut t: &[u8]) -> bool {
    while let Some((head, rest)) = t.split_first() {
        let len = match head >> 4 {
            0 => 64,
            1 => 128,
            _ => return false,
        };
        if head & 15 > 3 || rest.len() < len {
            return false;
        }
        t = &rest[len..];
    }
    true
}

fn huffman_ok(mut t: &[u8]) -> bool {
    while let Some((head, rest)) = t.split_first() {
        if head >> 4 > 1 || head & 15 > 3 || rest.len() < 16 {
            return false;
        }
        let codes: usize = rest[..16].iter().map(|n| usize::from(*n)).sum();
        if codes > 256 || rest.len() < 16 + codes {
            return false;
        }
        t = &rest[16 + codes..];
    }
    true
}

fn frame_of(body: &[u8]) -> Result<Frame, &'static str> {
    let [bits, h1, h0, w1, w0, n, each @ ..] = body else {
        return Err(DAMAGED);
    };
    if *bits != 8 || !matches!(n, 1 | 3) {
        return Err(COLOURS);
    }
    let height = u32::from(u16::from_be_bytes([*h1, *h0]));
    let width = u32::from(u16::from_be_bytes([*w1, *w0]));
    if width == 0 || height == 0 || each.len() != usize::from(*n) * 3 {
        return Err(DAMAGED);
    }
    let mut components = Vec::new();
    for c in each.chunks_exact(3) {
        let sampled = (1..=4).contains(&(c[1] >> 4)) && (1..=4).contains(&(c[1] & 15));
        if !sampled || c[2] > 3 || components.contains(&c[0]) {
            return Err(DAMAGED);
        }
        components.push(c[0]);
    }
    Ok(Frame {
        width,
        height,
        components,
    })
}

fn scan_ok(body: &[u8], f: &Frame) -> bool {
    let Some((n, rest)) = body.split_first() else {
        return false;
    };
    let n = usize::from(*n);
    if n == 0 || n > f.components.len() || rest.len() != 2 * n + 3 {
        return false;
    }
    let mut seen = Vec::new();
    for c in rest[..2 * n].chunks_exact(2) {
        if !f.components.contains(&c[0]) || seen.contains(&c[0]) {
            return false;
        }
        if c[1] >> 4 > 3 || c[1] & 15 > 3 {
            return false;
        }
        seen.push(c[0]);
    }
    true
}

/// Whether the notes a camera wrote (EXIF, from its TIFF header on) say to
/// turn or mirror the picture before showing it.
fn turned(t: &[u8]) -> bool {
    let little = t.starts_with(b"II*\0");
    if !little && !t.starts_with(b"MM\0*") {
        return false;
    }
    let u16_at = |at: usize| -> Option<u16> {
        let s = [*t.get(at)?, *t.get(at.checked_add(1)?)?];
        Some(match little {
            true => u16::from_le_bytes(s),
            false => u16::from_be_bytes(s),
        })
    };
    let first = t.get(4..8).map(|s| {
        let s = [s[0], s[1], s[2], s[3]];
        match little {
            true => u32::from_le_bytes(s),
            false => u32::from_be_bytes(s),
        }
    });
    let Some(first) = first.and_then(|f| usize::try_from(f).ok()) else {
        return false;
    };
    let count = u16_at(first).unwrap_or(0);
    let entry = |i: u16| first.checked_add(2 + 12 * usize::from(i));
    let said = (0..count).find_map(|i| {
        let e = entry(i)?;
        (u16_at(e)? == 0x0112).then(|| u16_at(e.checked_add(8)?))?
    });
    said.is_some_and(|o| (2..=8).contains(&o))
}

const PNG: &[u8] = b"\x89PNG\r\n\x1a\n";

fn png(b: &[u8]) -> Result<Clean, &'static str> {
    let mut out = PNG.to_vec();
    let mut at = PNG.len();
    let (mut width, mut height, mut colours) = (0, 0, 0);
    let (mut palette, mut clear, mut data) = (false, false, false);
    // the chunk before this one was of the picture's data
    let mut in_data = false;
    loop {
        let len = be32(b, at).ok_or(DAMAGED)? as usize;
        let start = at + 4;
        let end = start.checked_add(4 + len).ok_or(DAMAGED)?;
        let typed = b.get(start..end).ok_or(DAMAGED)?;
        if be32(b, end) != Some(crc(typed)) {
            return Err(DAMAGED);
        }
        let (name, body) = typed.split_at(4);
        let first = at == PNG.len();
        if first != (name == b"IHDR") {
            return Err(DAMAGED);
        }
        let keep = match name {
            b"IHDR" => {
                if body.len() != 13 {
                    return Err(DAMAGED);
                }
                (width, height) = (be32(b, start + 4).unwrap(), be32(b, start + 8).unwrap());
                colours = body[9];
                let depths: &[u8] = match colours {
                    0 => &[1, 2, 4, 8, 16],
                    3 => &[1, 2, 4, 8],
                    2 | 4 | 6 => &[8, 16],
                    _ => return Err(DAMAGED),
                };
                let sound = width > 0
                    && height > 0
                    && width.max(height) < 1 << 31
                    && depths.contains(&body[8])
                    && body[10] == 0
                    && body[11] == 0
                    && body[12] <= 1;
                if !sound {
                    return Err(DAMAGED);
                }
                true
            }
            b"PLTE" => {
                let n = body.len() / 3;
                if palette || clear || data || body.len() % 3 != 0 || !(1..=256).contains(&n) {
                    return Err(DAMAGED);
                }
                palette = true;
                // of any other, a palette is only advice
                colours == 3
            }
            b"tRNS" => {
                let sound = !clear
                    && !data
                    && match colours {
                        0 => body.len() == 2,
                        2 => body.len() == 6,
                        3 => palette && (1..=256).contains(&body.len()),
                        _ => false,
                    };
                if !sound {
                    return Err(DAMAGED);
                }
                clear = true;
                true
            }
            b"IDAT" => {
                if (data && !in_data) || (colours == 3 && !palette) {
                    return Err(DAMAGED);
                }
                data = true;
                true
            }
            b"IEND" => {
                if !data || !body.is_empty() {
                    return Err(DAMAGED);
                }
                true
            }
            // what a decoder may pass over is left out; what it may not is
            // none of the format's
            _ if name[0] & 0x20 != 0 => {
                if name == b"eXIf" && turned(body) {
                    return Err(TURNED);
                }
                false
            }
            _ => return Err(DAMAGED),
        };
        in_data = name == b"IDAT";
        if keep {
            out.extend_from_slice(&b[at..end + 4]);
        }
        at = end + 4;
        if name == b"IEND" {
            return Ok(Clean {
                kind: Kind::Png,
                bytes: out,
                width,
                height,
                used: at,
            });
        }
    }
}

/// The CRC-32 a PNG chunk ends with.
fn crc(bytes: &[u8]) -> u32 {
    !bytes.iter().fold(!0u32, |c, b| {
        (0..8).fold(c ^ u32::from(*b), |c, _| match c & 1 {
            1 => 0xedb8_8320 ^ (c >> 1),
            _ => c >> 1,
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLAIN: &[u8] = include_bytes!("../tests/pictures/plain.jpg");
    const PROGRESSIVE: &[u8] = include_bytes!("../tests/pictures/progressive.jpg");
    const DRAWN: &[u8] = include_bytes!("../tests/pictures/plain.png");

    fn segment(marker: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![0xff, marker];
        out.extend_from_slice(&(body.len() as u16 + 2).to_be_bytes());
        out.extend_from_slice(body);
        out
    }

    /// What a phone writes in a photo: which way up it is, and where it was
    /// taken.
    fn exif(orientation: u16) -> Vec<u8> {
        let mut t = b"MM\0*\0\0\0\x08\0\x02".to_vec();
        t.extend_from_slice(&[0x01, 0x12, 0, 3, 0, 0, 0, 1]);
        t.extend_from_slice(&orientation.to_be_bytes());
        t.extend_from_slice(&[0, 0]);
        t.extend_from_slice(&[0x88, 0x25, 0, 4, 0, 0, 0, 1, 0, 0, 0, 38]);
        t.extend_from_slice(b"\0\0\0\0GPS 47.3769 N 8.5417 E 2026:12:23 07:12:44 Pixel 9");
        t
    }

    /// `PLAIN` as it would come from a phone.
    fn photo(orientation: u16) -> Vec<u8> {
        let mut out = PLAIN[..2].to_vec();
        let mut notes = b"Exif\0\0".to_vec();
        notes.extend(exif(orientation));
        out.extend(segment(0xe1, &notes));
        out.extend(segment(
            0xe1,
            b"http://ns.adobe.com/xap/1.0/\0<xmp>Dan's garden",
        ));
        out.extend(segment(
            0xe2,
            b"ICC_PROFILE\0\x01\x01Display P3 of a Pixel 9",
        ));
        out.extend(segment(0xfe, b"taken at home"));
        out.extend_from_slice(&PLAIN[2..]);
        out.extend_from_slice(b"\0\0\0\x18ftypmp42 a few seconds of film, with sound");
        out
    }

    fn chunk(name: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let typed = [&name[..], body].concat();
        let mut out = (body.len() as u32).to_be_bytes().to_vec();
        out.extend_from_slice(&typed);
        out.extend_from_slice(&crc(&typed).to_be_bytes());
        out
    }

    fn holds(all: &[u8], some: &[u8]) -> bool {
        all.windows(some.len()).any(|w| w == some)
    }

    /// Of a photo as a phone writes it, nothing goes with the picture: not
    /// where and when it was taken, on what, a comment, its colours'
    /// profile, or the film after its end.
    #[test]
    fn a_photo_is_sent_without_where_and_when() {
        let c = clean(&photo(1)).unwrap();
        for told in [
            "GPS", "Pixel", "2026", "garden", "home", "ftyp", "Exif", "JFIF",
        ] {
            assert!(!holds(&c.bytes, told.as_bytes()), "{told}");
        }
        assert_eq!((c.kind, c.width, c.height), (Kind::Jpeg, 48, 40));
        // the picture itself is as it was: every table and the scan
        assert_eq!(c.bytes, clean(PLAIN).unwrap().bytes);
        let scan = PLAIN.windows(2).position(|w| w == [0xff, 0xda]).unwrap();
        assert!(c.bytes.ends_with(&PLAIN[scan..]));
        assert!(!holds(&to_send(&photo(1)).unwrap(), b"GPS"));
    }

    #[test]
    fn a_drawing_is_sent_without_what_was_written_in_it() {
        let end = DRAWN.len() - 12;
        let mut told = DRAWN[..33].to_vec();
        told.extend(chunk(b"tEXt", b"Author\0Dan"));
        told.extend(chunk(b"eXIf", &exif(1)));
        told.extend_from_slice(&DRAWN[33..end]);
        told.extend(chunk(b"tIME", &[7, 234, 12, 23, 7, 12, 44]));
        told.extend_from_slice(&DRAWN[end..]);
        told.extend_from_slice(b"and more");
        let c = clean(&told).unwrap();
        assert_eq!((c.kind, c.width, c.height), (Kind::Png, 24, 24));
        assert_eq!(c.bytes, clean(DRAWN).unwrap().bytes);
        for x in ["Author", "GPS", "tIME", "more"] {
            assert!(!holds(&c.bytes, x.as_bytes()), "{x}");
        }
    }

    /// A photo with a note to turn it would be shown lying down once the
    /// note is gone: said, and not sent.
    #[test]
    fn a_photo_that_lies_on_its_side_is_said_to() {
        for o in 2..=8 {
            assert_eq!(clean(&photo(o)).unwrap_err(), TURNED);
        }
        assert!(clean(&photo(0)).is_ok());
        let mut little = b"II*\0\x08\0\0\0\x01\0\x12\x01\x03\0\x01\0\0\0\x06\0\0\0".to_vec();
        assert!(turned(&little));
        little[18] = 1;
        assert!(!turned(&little));
    }

    /// What is sent is of one length, and read as what it was made of.
    #[test]
    fn every_picture_is_sent_at_one_length() {
        for (p, kind) in [
            (PLAIN, Kind::Jpeg),
            (PROGRESSIVE, Kind::Jpeg),
            (DRAWN, Kind::Png),
        ] {
            let sent = to_send(p).unwrap();
            assert_eq!(sent.len(), SENT_BYTES);
            let (k, file) = read(&sent).unwrap();
            assert_eq!((k, file), (kind, &clean(p).unwrap().bytes[..]));
            // and what was read is sent as it was
            assert_eq!(to_send(file).unwrap(), sent);
        }
    }

    /// The most a picture may be, for whoever sends one and whoever is
    /// sent one.
    #[test]
    fn a_picture_past_the_limits_is_neither_sent_nor_shown() {
        let frame = PLAIN.windows(2).position(|w| w == [0xff, 0xc0]).unwrap();
        let mut wide = PLAIN.to_vec();
        wide[frame + 7..frame + 9].copy_from_slice(&513u16.to_be_bytes());
        assert!(to_send(&wide).unwrap_err().contains("513 by 40"));
        let mut sent = clean(&wide).unwrap().bytes;
        sent.resize(SENT_BYTES, 0);
        assert_eq!(read(&sent), None);
        wide[frame + 7..frame + 9].copy_from_slice(&512u16.to_be_bytes());
        assert!(to_send(&wide).is_ok());

        let scan = PLAIN.windows(2).position(|w| w == [0xff, 0xda]).unwrap();
        let mut heavy = PLAIN[..scan + 14].to_vec();
        heavy.resize(SENT_BYTES + 100, 0x55);
        heavy.extend_from_slice(&[0xff, 0xd9]);
        assert!(to_send(&heavy).unwrap_err().contains("17 KB"));
    }

    /// Of what a contact sends, only what this software would have sent is
    /// taken: nothing left in it, nothing after it, and no other length.
    #[test]
    fn a_picture_with_more_in_it_is_not_taken() {
        let sent = to_send(PLAIN).unwrap();
        assert_eq!(read(&sent[..SENT_BYTES - 1]), None);
        assert_eq!(read(&[&sent[..], &[0]].concat()), None);
        let mut after = sent.clone();
        after[SENT_BYTES - 1] = 1;
        assert_eq!(read(&after), None);
        for told in [photo(1), PLAIN.to_vec()] {
            let mut told = told;
            told.resize(SENT_BYTES, 0);
            assert_eq!(read(&told), None, "what a phone writes is still in it");
        }
        assert_eq!(read(&vec![0; SENT_BYTES]), None);
        let mut other = b"<svg onload=".to_vec();
        other.resize(SENT_BYTES, b' ');
        assert_eq!(read(&other), None);
    }

    /// A picture kept in a way few programs show, or not one at all.
    #[test]
    fn what_is_no_ordinary_picture_is_refused() {
        for (bytes, why) in [
            (&b"GIF89a"[..], NOT_ONE),
            (b"RIFF\0\0\0\0WEBPVP8 ", NOT_ONE),
            (b"", NOT_ONE),
            (&PLAIN[..100], DAMAGED),
            (&DRAWN[..60], DAMAGED),
        ] {
            assert_eq!(clean(bytes).unwrap_err(), why);
        }
        let frame = PLAIN.windows(2).position(|w| w == [0xff, 0xc0]).unwrap();
        // arithmetic coding, and twelve bits a colour
        let mut p = PLAIN.to_vec();
        p[frame + 1] = 0xc9;
        assert_eq!(clean(&p).unwrap_err(), COLOURS);
        let mut p = PLAIN.to_vec();
        p[frame + 4] = 12;
        assert_eq!(clean(&p).unwrap_err(), COLOURS);
        // red, green and blue as they are, which only a note says
        let mut p = PLAIN[..2].to_vec();
        p.extend(segment(0xee, b"Adobe\0\x64\0\0\0\0\0"));
        p.extend_from_slice(&PLAIN[2..]);
        assert_eq!(clean(&p).unwrap_err(), COLOURS);
        // a chunk that no longer says what it did
        let mut p = DRAWN.to_vec();
        p[20] ^= 1;
        assert_eq!(clean(&p).unwrap_err(), DAMAGED);
    }

    /// Whatever the bytes are, they are cleaned or refused, and what was
    /// cleaned is left as it is by another cleaning.
    #[test]
    fn any_bytes_are_cleaned_or_refused() {
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = |n: usize| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x % n as u64) as usize
        };
        let turned = photo(1);
        let from = [PLAIN, PROGRESSIVE, DRAWN, &turned];
        let mut cleaned = 0;
        for i in 0..40_000 {
            let mut p = from[i % from.len()].to_vec();
            for _ in 0..=next(3) {
                let at = next(p.len());
                match next(4) {
                    0 => p[at] = next(256) as u8,
                    1 => p[at] = 0xff,
                    2 => p.truncate(at.max(1)),
                    _ => {
                        let some = p[at..(at + next(40)).min(p.len())].to_vec();
                        let to = next(p.len());
                        p.splice(to..to, some);
                    }
                }
            }
            if let Ok(c) = clean(&p) {
                cleaned += 1;
                let again = clean(&c.bytes).unwrap();
                assert_eq!(again.bytes, c.bytes);
                assert_eq!(again.used, c.bytes.len());
            }
            let mut sent = p;
            sent.resize(SENT_BYTES, 0);
            let _ = read(&sent);
        }
        assert!(cleaned > 1000, "{cleaned}");
    }
}
