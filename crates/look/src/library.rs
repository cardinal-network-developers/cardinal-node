//! The applications that come with Cardinal, and their looks: one copy, for
//! every window. Another space is drawn as well, by the look it brings or by
//! [`guess`](crate::guess).

use crate::{carry, guess, Document, Refused};

/// An application that comes with this.
#[derive(Clone)]
pub struct App {
    pub doc: Document,
    /// The document's encoding: the application is named by its hash, so these
    /// bytes never change.
    pub encoded: Vec<u8>,
    /// What it is for, in its own sentence.
    pub sentence: String,
    /// What stands on its icon.
    pub glyph: &'static str,
    /// Its looks to choose from, each with its name. The first is the one a
    /// space of it has where it brings none.
    pub looks: &'static [(&'static str, &'static str)],
}

/// What stands on the icon of a space of any other application. As an SVG
/// path says it, on 24 by 24, drawn as lines 2 wide with round ends.
pub const GLYPH: &str = "M4 4h6v6H4zM14 4h6v6h-6zM4 14h6v6H4zM14 14h6v6h-6z";

/// A basket; ticked lines; a pot on the stove.
const BASKET: &str = "M3 10h18l-2 10H5L3 10zM8 10l3-6M16 10l-3-6M9.5 14v3M14.5 14v3";
const TICKS: &str =
    "M3.5 6l1.5 1.5L8 4.5M3.5 12l1.5 1.5L8 10.5M3.5 18l1.5 1.5L8 16.5M12 6h8.5M12 12h8.5M12 18h8.5";
const POT: &str = "M5 11h14v5a4 4 0 0 1-4 4H9a4 4 0 0 1-4-4v-5zM2.5 13H5M19 13h2.5M9 7.5c0-1.5 1.5-1.5 1.5-3.5M13.5 7.5c0-1.5 1.5-1.5 1.5-3.5";

/// A ball of yarn, and its end.
const YARN: &str = "M12 3a8 8 0 1 0 0 16a8 8 0 0 0 0-16zM5.2 7.2c4 .3 8.3 3.5 9.8 11.1M8.5 4c4.5 1 8.5 4.5 10.5 10.5M4.2 12.5c2.8.4 5 2.5 6 6M12 19c3 2.5 6 2 8.5 1.5";

/// Those there are. One more is added at the end.
pub fn library() -> Vec<App> {
    macro_rules! app {
        ($app:literal, $glyph:ident, $($name:literal $n:literal),*) => {
            (include_str!(concat!("../apps/", $app, ".json")), $glyph, &[$(($name, include_str!(concat!("../looks/", $app, "-", $n, ".json")))),*])
        };
    }
    type Looks = &'static [(&'static str, &'static str)];
    let all: [(&str, &str, Looks); 4] = [
        app!("shopping", BASKET, "Plain" 1, "For the shop" 2, "Calm" 3),
        app!("chores", TICKS, "Plain" 1, "For children" 2, "For the wall" 3),
        app!("recipes", POT, "Plain" 1, "Cookbook" 2, "Magazine" 3),
        app!("patterns", YARN, "Row by row" 1, "Propped up" 2, "Leaflet" 3),
    ];
    let app = |(text, glyph, looks): (&str, _, _)| {
        let (doc, encoded) = Document::written(text).expect("it comes with this");
        App {
            doc,
            encoded,
            sentence: serde_json::from_str::<serde_json::Value>(text).expect("as before")
                ["sentence"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
            glyph,
            looks,
        }
    };
    all.into_iter().map(app).collect()
}

/// What a window opens a space by.
pub struct Opened {
    pub doc: Document,
    /// The look the space brings, where that is one.
    pub brings: Option<String>,
    /// The look for a space that brings none: the first of those there are, or
    /// a ready arrangement.
    pub own: String,
    /// Those there are to pick from, each with its name.
    pub looks: &'static [(&'static str, &'static str)],
}

/// Opens a space by what the service says of it (`look`): the document it
/// holds and the look it brings. None for a document that cannot be read.
pub fn open(document: &[u8], brings: Option<&[u8]>) -> Option<Opened> {
    let known = library().into_iter().find(|a| a.encoded == document);
    let (doc, looks) = match known {
        Some(a) => (a.doc, a.looks),
        None => (Document::decode(document)?, &[][..]),
    };
    let own = looks.first().map(|(_, l)| (*l).to_owned());
    Some(Opened {
        brings: brings.and_then(|b| written(&doc, looks, b).ok()),
        own: own.unwrap_or_else(|| guess(&doc)),
        doc,
        looks,
    })
}

/// A look that came in its encoding, in words: where it is one of `looks`,
/// by that one's own, so that it is known again among them.
pub fn written(doc: &Document, looks: &[(&str, &str)], encoded: &[u8]) -> Result<String, Refused> {
    let text = carry::decode(encoded, doc)?;
    let same = |l: &&str| carry::encode(l, doc).is_ok_and(|e| e == encoded);
    let known = looks.iter().map(|(_, l)| *l).find(same);
    Ok(known.map_or(text, str::to_owned))
}
