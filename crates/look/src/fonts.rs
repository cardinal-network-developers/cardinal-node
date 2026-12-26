//! The fonts looks are drawn with, for a window that brings them along: by
//! their file names. Where each is from is in `fonts/FROM.md`.

macro_rules! fonts {
    ($($name:literal),*) => { &[$(($name, include_bytes!(concat!("../fonts/", $name)))),*] };
}

pub static ALL: &[(&str, &[u8])] = fonts![
    "Bricolage.ttf",
    "Caveat.ttf",
    "Fraunces.ttf",
    "Inter.ttf",
    "Nunito.ttf",
    "SourceSerif.ttf",
    "SourceSerif-Italic.ttf"
];
