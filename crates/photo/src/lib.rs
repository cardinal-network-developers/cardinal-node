//! A picture somebody chose, with nothing in the file but the picture.
//!
//! A phone writes into a photo where it was taken, when, and on what, and a
//! smaller picture of it, which may show what was cut off; some put a film or
//! a second picture after its end. Who chooses a picture means the picture,
//! and others get the file. [`bare`] leaves all that out, and does not draw
//! the picture again: every bit that draws it stays as it was, with its
//! colours and the note of which way up it is.
//!
//! It is for what is chosen as a picture. A file sent as a file is nobody's
//! to change.

/// Why a file cannot be made bare.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Not {
    /// It is none of the kinds that [`takes`] knows. A window that can open it
    /// makes a JPEG or a PNG of it, and with that it is bare.
    Taken,
    /// It breaks off, or is not what it begins as.
    Whole,
}

impl std::fmt::Display for Not {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(match self {
            Not::Taken => "that is not a JPEG, PNG, WebP or GIF picture",
            Not::Whole => "that picture is damaged",
        })
    }
}

impl std::error::Error for Not {}

const PNG: &[u8] = b"\x89PNG\r\n\x1a\n";

type Way = fn(&[u8]) -> Option<Vec<u8>>;

fn way(b: &[u8]) -> Option<Way> {
    let webp = b.starts_with(b"RIFF") && b.get(8..12) == Some(b"WEBP");
    match b {
        _ if b.starts_with(&[0xff, 0xd8, 0xff]) => Some(jpeg),
        _ if b.starts_with(PNG) => Some(png),
        _ if b.starts_with(b"GIF87a") || b.starts_with(b"GIF89a") => Some(gif),
        _ if webp => Some(webp_),
        _ => None,
    }
}

/// Whether a file that begins so, with twelve bytes or more, is of a kind
/// [`bare`] can take: a JPEG, a PNG, a WebP or a GIF.
pub fn takes(head: &[u8]) -> bool {
    way(head).is_some()
}

/// The picture with nothing beside it.
pub fn bare(file: &[u8]) -> Result<Vec<u8>, Not> {
    way(file).ok_or(Not::Taken)?(file).ok_or(Not::Whole)
}

// ---- Which way up ----

/// What a camera wrote (EXIF, from its TIFF header on) of which way up the
/// picture is: 2 to 8, or none where it is as it stands.
fn turned(t: &[u8]) -> Option<u8> {
    let little = t.starts_with(b"II*\0");
    if !little && !t.starts_with(b"MM\0*") {
        return None;
    }
    let number = |at: usize, long: usize| -> Option<usize> {
        let b = t.get(at..at.checked_add(long)?)?;
        let add = |n: usize, b: &u8| n << 8 | usize::from(*b);
        Some(match little {
            true => b.iter().rev().fold(0, add),
            false => b.iter().fold(0, add),
        })
    };
    let first = number(4, 4)?;
    let entry = |i: usize| first.checked_add(2 + 12 * i);
    let is = |e: &usize| number(*e, 2) == Some(0x0112);
    let e = (0..number(first, 2)?).filter_map(entry).find(is)?;
    let says = u8::try_from(number(e + 8, 2)?).ok()?;
    (2..=8).contains(&says).then_some(says)
}

/// The same in few bytes, and nothing else said.
fn turn(says: u8) -> [u8; 26] {
    let mut t = *b"MM\0*\0\0\0\x08\0\x01\x01\x12\0\x03\0\0\0\x01\0\0\0\0\0\0\0\0";
    t[19] = says;
    t
}

/// A camera's notes, with or without what they begin with in a JPEG.
fn notes(b: &[u8]) -> &[u8] {
    b.strip_prefix(b"Exif\0\0").unwrap_or(b)
}

// ---- JPEG ----

fn jpeg(b: &[u8]) -> Option<Vec<u8>> {
    let (mut first, mut rest) = (vec![0xff, 0xd8], Vec::with_capacity(b.len()));
    let (mut up, mut framed, mut drawn) = (None, false, false);
    let mut at = 2;
    loop {
        // what stands between two parts belongs to neither, and is passed over
        // by all that open a JPEG; one that is broken off in its picture is shown
        // as far as it goes
        let next = b
            .get(at..)?
            .windows(2)
            .position(|w| w[0] == 0xff && w[1] != 0xff);
        let marker = match next {
            Some(n) => b[at + n + 1],
            None if drawn => 0xd9,
            None => return None,
        };
        at += next.unwrap_or(0) + 2;
        match marker {
            0xd9 => break,
            // these stand alone, and mean nothing here
            0x00 | 0x01 | 0xd0..=0xd8 => continue,
            _ => {}
        }
        let long = usize::from(u16::from_be_bytes([*b.get(at)?, *b.get(at + 1)?]));
        let body = b.get(at + 2..at.checked_add(long)?)?;
        at += long;
        let put = |to: &mut Vec<u8>, body: &[u8]| {
            to.extend([0xff, marker]);
            to.extend((body.len() as u16 + 2).to_be_bytes());
            to.extend(body);
        };
        match marker {
            // what it is and how dense, without the small picture that may follow
            0xe0 if first.len() == 2 && body.starts_with(b"JFIF\0") && body.len() >= 14 => {
                put(&mut first, &[&body[..12], &[0, 0]].concat())
            }
            0xe1 if body.starts_with(b"Exif\0") => up = up.or(turned(notes(body))),
            // its colours: their profile, and how they are stored
            0xe2 if body.starts_with(b"ICC_PROFILE\0") => put(&mut rest, body),
            0xee if body.starts_with(b"Adobe") && body.len() >= 12 => put(&mut rest, &body[..12]),
            // what draws it
            0xc0..=0xcf | 0xdb..=0xdf => {
                framed |= !matches!(marker, 0xc4 | 0xc8 | 0xcc | 0xdb..=0xdf);
                put(&mut rest, body);
            }
            0xda => {
                put(&mut rest, body);
                // up to the next part; what is drawn has no such two bytes
                let part = |w: &[u8]| w[0] == 0xff && !matches!(w[1], 0 | 0xd0..=0xd7 | 0xff);
                let end = b[at..].windows(2).position(part);
                let end = end.map_or(b.len(), |n| at + n);
                rest.extend(&b[at..end]);
                (at, drawn) = (end, true);
            }
            _ => {}
        }
    }
    if !framed || !drawn {
        return None;
    }
    if let Some(up) = up {
        let t = turn(up);
        first.extend([0xff, 0xe1, 0, t.len() as u8 + 8]);
        first.extend(b"Exif\0\0");
        first.extend(t);
    }
    first.append(&mut rest);
    first.extend([0xff, 0xd9]);
    Some(first)
}

// ---- PNG ----

fn png(b: &[u8]) -> Option<Vec<u8>> {
    let mut out = PNG.to_vec();
    let (mut at, mut up, mut drawn, mut after_head) = (PNG.len(), None, false, 0);
    loop {
        let long = u32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?);
        let end = (at + 12).checked_add(long as usize)?;
        let chunk = b.get(at..end)?;
        let (name, body) = (&chunk[4..8], &chunk[8..chunk.len() - 4]);
        if (at == PNG.len()) != (name == b"IHDR") {
            return None;
        }
        at = end;
        match name {
            b"IHDR" => {
                out.extend(chunk);
                after_head = out.len();
            }
            b"IDAT" => {
                drawn = true;
                out.extend(chunk);
            }
            b"IEND" => {
                out.extend(chunk);
                break;
            }
            b"eXIf" => up = turned(body),
            // its palette and what is clear of it, its colours, how large it is
            // to be, what stands behind it, and how it moves
            b"PLTE" | b"tRNS" | b"cHRM" | b"gAMA" | b"iCCP" | b"sBIT" | b"sRGB" | b"cICP"
            | b"mDCV" | b"cLLI" | b"pHYs" | b"bKGD" | b"acTL" | b"fcTL" | b"fdAT" => {
                out.extend(chunk)
            }
            // what may not be passed over, and is none of the format's
            _ if name[0] & 0x20 == 0 => return None,
            _ => {}
        }
    }
    if !drawn {
        return None;
    }
    if let Some(up) = up {
        let typed = [&b"eXIf"[..], &turn(up)].concat();
        let mut chunk = (typed.len() as u32 - 4).to_be_bytes().to_vec();
        chunk.extend(&typed);
        chunk.extend(crc(&typed).to_be_bytes());
        out.splice(after_head..after_head, chunk);
    }
    Some(out)
}

/// The CRC-32 a PNG's chunk ends with.
fn crc(b: &[u8]) -> u32 {
    let bit = |c: u32, _| (c >> 1) ^ (0xedb8_8320 & (c & 1).wrapping_neg());
    let byte = |c: u32, b: &u8| (0..8).fold(c ^ u32::from(*b), bit);
    !b.iter().fold(!0, byte)
}

// ---- WebP ----

/// The parts of a WebP, or of one picture of a moving one: name and body.
fn parts(mut b: &[u8]) -> Option<Vec<(&[u8], &[u8])>> {
    let mut all = Vec::new();
    while !b.is_empty() {
        let (name, rest) = b.split_at_checked(4)?;
        let (long, rest) = rest.split_at_checked(4)?;
        let long = u32::from_le_bytes(long.try_into().ok()?) as usize;
        let (body, rest) = rest.split_at_checked(long)?;
        // to an even length, which some leave out at the very end
        b = rest.get(long % 2..).unwrap_or_default();
        all.push((name, body));
    }
    Some(all)
}

fn webp_(b: &[u8]) -> Option<Vec<u8>> {
    fn put(to: &mut Vec<u8>, name: &[u8], body: &[u8]) {
        to.extend(name);
        to.extend((body.len() as u32).to_le_bytes());
        to.extend(body);
        to.resize(to.len() + body.len() % 2, 0);
    }
    let draws = |name: &[u8]| matches!(name, b"VP8 " | b"VP8L" | b"ALPH");
    const NOTES: u8 = 0x08;
    const MORE: u8 = 0x04;

    let long = u32::from_le_bytes(b.get(4..8)?.try_into().ok()?) as usize;
    let all = parts(b.get(12..long.checked_add(8)?)?)?;
    let large = all.first()?.0 == b"VP8X";
    let up = all.iter().find(|p| p.0 == b"EXIF" && large);
    let up = up.and_then(|p| turned(notes(p.1)));
    let (mut out, mut drawn) = (b"RIFF\0\0\0\0WEBP".to_vec(), false);
    for (name, body) in all {
        match name {
            b"VP8X" => {
                let mut body = body.to_vec();
                let says = body.first_mut()?;
                *says = *says & !(NOTES | MORE) | if up.is_some() { NOTES } else { 0 };
                put(&mut out, name, &body);
            }
            b"ICCP" | b"ANIM" => put(&mut out, name, body),
            // one picture of many: where it stands, and its own parts
            b"ANMF" => {
                let (head, rest) = body.split_at_checked(16)?;
                let mut one = head.to_vec();
                for (name, body) in parts(rest)?.into_iter().filter(|p| draws(p.0)) {
                    put(&mut one, name, body);
                }
                put(&mut out, name, &one);
                drawn = true;
            }
            _ if draws(name) => {
                put(&mut out, name, body);
                drawn = true;
            }
            _ => {}
        }
    }
    if let Some(up) = up {
        put(&mut out, b"EXIF", &turn(up));
    }
    let long = u32::try_from(out.len() - 8).ok()?;
    out[4..8].copy_from_slice(&long.to_le_bytes());
    drawn.then_some(out)
}

// ---- GIF ----

fn gif(b: &[u8]) -> Option<Vec<u8>> {
    /// How long the colours are that a byte of a head says follow it.
    fn colours(says: u8) -> usize {
        match says & 0x80 {
            0 => 0,
            _ => 3 << ((says & 7) + 1),
        }
    }
    // small pieces, each with its length before it, up to an empty one
    let pieces = |mut at: usize| {
        while *b.get(at)? > 0 {
            at += usize::from(b[at]) + 1;
        }
        Some(at + 1)
    };
    let mut at = 13 + colours(*b.get(10)?);
    let mut out = b.get(..at)?.to_vec();
    let mut drawn = false;
    loop {
        let (end, keep) = match *b.get(at)? {
            0x3b => break,
            0x2c => {
                drawn = true;
                (pieces(at + 11 + colours(*b.get(at + 9)?))?, true)
            }
            0x21 => {
                let what = b.get(at + 3..at + 14);
                let again = matches!(what, Some(b"NETSCAPE2.0" | b"ANIMEXTS1.0"));
                // how long each is seen, words drawn on it, and how often it is gone through
                let keep = matches!(b.get(at + 1)?, 0xf9 | 0x01) || b[at + 1] == 0xff && again;
                (pieces(at + 2)?, keep)
            }
            _ => return None,
        };
        let part = b.get(at..end)?;
        if keep {
            out.extend(part);
        }
        at = end;
    }
    out.push(0x3b);
    drawn.then_some(out)
}
