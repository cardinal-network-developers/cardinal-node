//! `files/make.py` makes the photos: each says in several places where it was
//! taken, when, and on what, and lies on its side with a note to turn it.

use photo::{bare, takes, Not};

const JPG: &[u8] = include_bytes!("files/photo.jpg");
const PNG: &[u8] = include_bytes!("files/photo.png");
const WEBP: &[u8] = include_bytes!("files/photo.webp");
const MOVES: &[u8] = include_bytes!("files/moves.webp");
const GIF: &[u8] = include_bytes!("files/moves.gif");
const HEIC: &[u8] = include_bytes!("files/photo.heic");
const ALL: [&[u8]; 5] = [JPG, PNG, WEBP, MOVES, GIF];

fn at(all: &[u8], some: &[u8]) -> Option<usize> {
    all.windows(some.len()).position(|w| w == some)
}

/// The note to turn it, and no other.
const TURN: &[u8] = b"MM\0*\0\0\0\x08\0\x01\x01\x12\0\x03\0\0\0\x01\0\x06\0\0\0\0\0\0";

#[test]
fn nothing_goes_along_but_the_picture() {
    let told: [&[u8]; 9] = [
        b"home",
        b"GPS",
        b"Made-up",
        b"2026",
        b"THUMBNAIL",
        b"XMP",
        b"xmp",
        b"ftyp",
        b"tIME",
    ];
    for file in ALL {
        assert!(told.iter().any(|t| at(file, t).is_some()));
        let b = bare(file).unwrap();
        for t in told {
            assert_eq!(at(&b, t), None, "{}", String::from_utf8_lossy(t));
        }
        assert!(b.len() < file.len());
        assert_eq!(bare(&b).unwrap(), b, "and there is no more to take out");
    }
}

/// What draws it is as it was, bit for bit, and so are its colours.
#[test]
fn the_picture_is_not_drawn_again() {
    let b = bare(JPG).unwrap();
    let (scan, end) = (at(JPG, &[0xff, 0xda]).unwrap(), at(JPG, b"\0\0\0\x18ftyp"));
    // the small picture within the notes has a scan too, and it comes first
    let scan = at(&JPG[scan + 2..], &[0xff, 0xda]).map_or(scan, |n| scan + 2 + n);
    assert!(b.ends_with(&JPG[scan..end.unwrap()]));
    assert!(b.starts_with(b"\xff\xd8\xff\xe0\0\x10JFIF\0"));

    let part = |b: &[u8], name: &[u8], big: bool| {
        let n = at(b, name).unwrap();
        let four = |at: usize| <[u8; 4]>::try_from(&b[at..at + 4]).unwrap();
        let long = match big {
            true => u32::from_be_bytes(four(n - 4)),
            false => u32::from_le_bytes(four(n + 4)),
        };
        b[n..n + 8 + long as usize].to_vec()
    };
    let b = bare(PNG).unwrap();
    for name in [b"IHDR", b"iCCP", b"pHYs", b"IDAT", b"IEND"] {
        assert_eq!(part(&b, name, true), part(PNG, name, true));
    }
    let b = bare(WEBP).unwrap();
    for name in [b"ICCP", b"VP8 "] {
        assert_eq!(part(&b, name, false), part(WEBP, name, false));
    }
    assert_eq!(
        b.len() as u32 - 8,
        u32::from_le_bytes(b[4..8].try_into().unwrap())
    );
    let b = bare(MOVES).unwrap();
    assert_eq!(part(&b, b"ANMF", false), part(MOVES, b"ANMF", false));
    assert_eq!(b.windows(4).filter(|w| w == b"ANMF").count(), 2);
    let b = bare(GIF).unwrap();
    assert!(at(&b, b"NETSCAPE2.0").is_some());
}

#[test]
fn it_stays_the_right_way_up() {
    for file in [JPG, PNG, WEBP] {
        let b = bare(file).unwrap();
        assert!(at(&b, TURN).is_some());
        // one that stands as it is seen needs no note, nor has one
        let mut stands = file.to_vec();
        let note = at(&stands, b"\x01\x12\0\x03\0\0\0\x01\0\x06").unwrap();
        stands[note + 9] = 1;
        let b = bare(&stands).unwrap();
        assert_eq!(at(&b, b"MM\0*"), None);
        assert_eq!(
            at(&b, b"Exif").or(at(&b, b"EXIF")).or(at(&b, b"eXIf")),
            None
        );
    }
    // the notes of some cameras have their numbers the other way round
    let notes = at(JPG, b"MM\0*").unwrap();
    let little = b"II*\0\x08\0\0\0\x01\0\x12\x01\x03\0\x01\0\0\0\x08\0\0\0\0\0\0\0";
    let mut other = JPG.to_vec();
    other[notes..notes + little.len()].copy_from_slice(little);
    let b = bare(&other).unwrap();
    assert_eq!(b[at(&b, b"MM\0*").unwrap() + 19], 8);
}

#[test]
fn what_it_cannot_take_it_says() {
    assert!(ALL.iter().all(|f| takes(&f[..12])));
    assert!(!takes(HEIC) && !takes(b"") && !takes(b"RIFF\0\0\0\0WAVE"));
    assert_eq!(bare(HEIC), Err(Not::Taken));
    assert_eq!(bare(b"\xff\xd8\xff"), Err(Not::Whole));
    // one that breaks off in the picture is shown so far, and is taken so far
    let end = at(JPG, b"\0\0\0\x18ftyp").unwrap();
    let b = bare(&JPG[..end - 100]).unwrap();
    assert!(b.ends_with(&[0xff, 0xd9]) && at(&b, b"home").is_none());
}

/// Whatever the bytes, it answers; and what it gives says nothing more.
#[test]
fn damaged_ones_do_no_harm() {
    for file in ALL {
        for n in 0..file.len() {
            let _ = bare(&file[..n]);
            for x in [0, 1, 0x7f, 0xff] {
                let mut b = file.to_vec();
                b[n] = x;
                if let Ok(b) = bare(&b) {
                    assert_eq!(bare(&b).as_deref(), Ok(&b[..]), "{n} {x}");
                }
            }
        }
    }
}
