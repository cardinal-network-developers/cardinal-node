//! A look and a document as they travel: in the base encoding, never as JSON.
//! `basics/looks.md` has the numbers. JSON is how both are written here, by
//! hand or by a model, and how a window holds a look.

use crate::json::Json;
use crate::read::{Look, Refused, MOST_BYTES};
use crate::{Document, Field, Kind, Type};
use cardinal_encoding::{Record, Value as Wire, MAX_DEPTH};

/// The kind of a look's node, until the document that defines it is published.
pub const DRAFT: &[u8] = b"cardinal basics looks, draft 1";

/// The words a look may use for what it says, each numbered by its place from
/// 1. One is only ever added at the end.
#[rustfmt::skip]
const NAMES: &[&str] = &[
    "mood", "home", "open", "add",
    "colour", "second", "paper", "titles", "words", "corners", "air",
    "pad", "gap", "grow", "fill", "line", "lift", "wrap", "most", "align", "spread", "width", "tall", "dim", "shape",
    "wide", "on",
    "column", "row", "over", "picture", "text", "say", "pill", "person", "people", "tick", "space", "progress",
    "first", "each", "group", "when", "arrange",
    "in", "at", "else", "as", "before", "after", "lines", "ink", "strike", "italic", "strong", "unit", "size",
    "of", "show", "columns", "numbers", "skip", "take", "sort", "done", "then", "only", "not", "filter",
    "head", "side", "card", "groupGap",
    "title", "small", "about", "facts", "list", "steps", "lead", "note", "right", "who",
    "tap", "does", "fold",
    "down", "count",
];

/// Those that say yes or no, which the base encoding has as 1 and 0. `corners`
/// is one in a box and a word in the mood.
const YES: &[&str] = &[
    "corners", "lift", "wrap", "tall", "people", "group", "italic", "strong", "numbers", "side",
    "down",
];

/// Those that hold something for each of some names of the document's: a list
/// of `{1: the name, 2: what it has}`.
const BY_NAME: &[&str] = &["open", "only", "not"];

fn no(why: impl Into<String>) -> Refused {
    Refused {
        at: String::new(),
        why: why.into(),
    }
}

/// A look as it travels, checked first.
pub fn encode(look: &str, doc: &Document) -> Result<Vec<u8>, Refused> {
    Look::read(look, doc)?;
    let json: Json = serde_json::from_str(look).map_err(|e| no(e.to_string()))?;
    encoded(&json)
}

/// The bytes a look travels in, if it may.
pub(crate) fn encoded(json: &Json) -> Result<Vec<u8>, Refused> {
    let out = to_wire(json, "")?;
    if out.depth() > MAX_DEPTH {
        return Err(no("Its boxes stand too deep in each other to be sent."));
    }
    let Wire::Record(out) = out else {
        return Err(no("A look is not a list."));
    };
    let out = out.encode();
    fits(&out)?;
    Ok(out)
}

/// The look that came as these bytes, as it is written, checked against the
/// document of the space it came with.
pub fn decode(bytes: &[u8], doc: &Document) -> Result<String, Refused> {
    fits(bytes)?;
    let r = Record::decode(bytes)
        .map_err(|e| no(format!("It is not in the form a look travels in: {e}.")))?;
    let look = serde_json::to_string(&record(&r)?).map_err(|e| no(e.to_string()))?;
    Look::read(&look, doc)?;
    Ok(look)
}

fn fits(bytes: &[u8]) -> Result<(), Refused> {
    match bytes.len() {
        n if n > MOST_BYTES => Err(no(format!(
            "The look is {n} bytes long, and may be {MOST_BYTES} at most."
        ))),
        _ => Ok(()),
    }
}

fn to_wire(j: &Json, name: &str) -> Result<Wire, Refused> {
    Ok(match j {
        Json::Bool(b) => Wire::from(*b),
        Json::Whole(n) => Wire::from(*n),
        Json::Text(t) => Wire::from(t.as_str()),
        Json::List(all) => Wire::List(
            all.iter()
                .map(|v| to_wire(v, ""))
                .collect::<Result<_, _>>()?,
        ),
        Json::Named(all) if BY_NAME.contains(&name) => {
            let one = |(k, v): &(String, Json)| {
                Ok(Wire::Record(
                    Record::new().with(1, k.as_str()).with(2, to_wire(v, "")?),
                ))
            };
            Wire::List(all.iter().map(one).collect::<Result<_, _>>()?)
        }
        Json::Named(all) => {
            let mut r = Record::new();
            for (k, v) in all {
                let n = NAMES
                    .iter()
                    .position(|n| n == k)
                    .ok_or_else(|| no(format!("A look has no “{k}”.")))?;
                r.insert(n as u64 + 1, to_wire(v, k)?);
            }
            Wire::Record(r)
        }
        Json::Null | Json::Other(_) => return Err(no(format!("A look cannot hold {}.", j.what()))),
    })
}

type Written = serde_json::Value;

fn from_wire(v: &Wire, name: &str) -> Result<Written, Refused> {
    let yes = v.as_bool().filter(|_| YES.contains(&name));
    if let Some(yes) = yes {
        return Ok(yes.into());
    }
    Ok(match v {
        Wire::Int(_) => v
            .as_int()
            .ok_or_else(|| no("A number in it is too large."))?
            .into(),
        Wire::Text(t) => t.as_str().into(),
        Wire::Bytes(_) => return Err(no("A look cannot hold bytes.")),
        Wire::List(all) if BY_NAME.contains(&name) => {
            let mut out = serde_json::Map::new();
            for v in all {
                let r = v.as_record().filter(|r| r.len() == 2);
                let (Some(k), Some(v)) = (
                    r.and_then(|r| r.get(1)?.as_text()),
                    r.and_then(|r| r.get(2)),
                ) else {
                    return Err(no(format!("“{name}” holds names, and something for each.")));
                };
                if out.insert(k.to_owned(), from_wire(v, "")?).is_some() {
                    return Err(no(format!("“{k}” is given twice.")));
                }
            }
            Written::Object(out)
        }
        Wire::List(all) => Written::Array(
            all.iter()
                .map(|v| from_wire(v, ""))
                .collect::<Result<_, _>>()?,
        ),
        Wire::Record(_) if BY_NAME.contains(&name) => {
            return Err(no(format!("“{name}” is a list of names.")))
        }
        Wire::Record(r) => record(r)?,
    })
}

fn record(r: &Record) -> Result<Written, Refused> {
    let one = |(n, v): (&u64, &Wire)| {
        let name = usize::try_from(*n)
            .ok()
            .and_then(|n| NAMES.get(n.checked_sub(1)?));
        let name = name.ok_or_else(|| {
            no(format!(
                "It says something this version does not know ({n})."
            ))
        })?;
        Ok(((*name).to_owned(), from_wire(v, name)?))
    };
    r.iter()
        .map(one)
        .collect::<Result<_, _>>()
        .map(Written::Object)
}

// ---- Documents ----

/// The types of a field, by their numbers from 1.
const TYPES: [Type; 10] = [
    Type::Text,
    Type::Integer,
    Type::Boolean,
    Type::Bytes,
    Type::Time,
    Type::Node,
    Type::Member,
    Type::File,
    Type::Record,
    Type::Day,
];

impl Document {
    /// The part of a document that a look needs, of its encoding
    /// (`profiles.md`, The application document). The service has checked it.
    pub fn decode(bytes: &[u8]) -> Option<Document> {
        let r = Record::decode(bytes).ok()?;
        let all = |r: &Record, key| -> Option<Vec<Record>> {
            r.get(key)?
                .as_list()?
                .iter()
                .map(|v| v.as_record().cloned())
                .collect()
        };
        let field = |f: &Record| {
            Some(Field {
                key: f.uint(1).ok()?,
                name: f.text(2).ok()?.to_owned(),
                ty: *TYPES.get((f.uint(3).ok()? as usize).checked_sub(1)?)?,
                list: f.opt_bool(4).ok()? == Some(true),
                choices: match f.get(5) {
                    None => Vec::new(),
                    Some(v) => v
                        .as_list()?
                        .iter()
                        .map(|c| c.as_text().map(str::to_owned))
                        .collect::<Option<_>>()?,
                },
            })
        };
        let kind = |k: &Record| {
            Some(Kind {
                kind: k.uint(1).ok()?,
                name: k.text(2).ok()?.to_owned(),
                within: k
                    .list(3)
                    .ok()?
                    .iter()
                    .map(Wire::as_uint)
                    .collect::<Option<_>>()?,
                fields: all(k, 5)?.iter().map(field).collect::<Option<_>>()?,
            })
        };
        Some(Document {
            name: r.text(1).ok()?.to_owned(),
            kinds: all(&r, 5)?.iter().map(kind).collect::<Option<_>>()?,
        })
    }

    /// What a document says of itself in words, of its encoding: its one
    /// sentence, and what each kind and field means.
    pub fn said(bytes: &[u8]) -> Option<(String, String)> {
        let r = Record::decode(bytes).ok()?;
        Some((r.text(2).ok()?.to_owned(), r.text(6).ok()?.to_owned()))
    }

    /// Whether a space of it is never anyone's but its owner's, by its encoding:
    /// the private side of some application, as a rule.
    pub fn alone(bytes: &[u8]) -> bool {
        let sharing = |r: Record| r.opt_record(4).ok()??.opt_bool(1).ok()?;
        Record::decode(bytes).ok().and_then(sharing) == Some(false)
    }

    /// A document and its encoding, of the JSON it is written in: what this
    /// has, a `sentence` and `words`. A space of it may have other members,
    /// who may write in it.
    pub fn written(text: &str) -> Result<(Document, Vec<u8>), String> {
        #[derive(serde::Deserialize)]
        struct Said {
            sentence: String,
            words: String,
        }
        let doc: Document = serde_json::from_str(text).map_err(|e| e.to_string())?;
        let said: Said = serde_json::from_str(text).map_err(|e| e.to_string())?;
        // no service takes a document that declares it (`apps.md`)
        let kept = |f: &Field| f.key == 0 || f.key == 15;
        if let Some(k) = doc.kinds.iter().find(|k| k.fields.iter().any(kept)) {
            return Err(format!(
                "A field of {} has the key 0 or 15, which is not an application's to use.",
                k.name
            ));
        }
        let field = |f: &Field| {
            let ty = TYPES.iter().position(|t| *t == f.ty).expect("all of them") as u64 + 1;
            let choices = || Wire::list(f.choices.iter().map(|c| Wire::from(c.as_str())));
            Wire::Record(
                Record::new()
                    .with(1, f.key)
                    .with(2, f.name.as_str())
                    .with(3, ty)
                    .with_opt(4, f.list.then_some(true))
                    .with_opt(5, (!f.choices.is_empty()).then(choices)),
            )
        };
        let kind = |k: &Kind| {
            let within = Wire::list(k.within.iter().map(|w| Wire::from(*w)));
            Wire::Record(
                Record::new()
                    .with(1, k.kind)
                    .with(2, k.name.as_str())
                    .with(3, within)
                    .with(5, Wire::list(k.fields.iter().map(field))),
            )
        };
        let encoded = Record::new()
            .with(0, 14u64)
            .with(1, doc.name.as_str())
            .with(2, said.sentence)
            .with(4, Record::new().with(1, true).with(2, 1u64))
            .with(5, Wire::list(doc.kinds.iter().map(kind)))
            .with(6, said.words)
            .encode();
        Ok((doc, encoded))
    }
}
