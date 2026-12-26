//! The ready arrangements, and the look a space has when nobody gave it one:
//! written in the same boxes anybody's look is, and read as those are.

use crate::json::Json;
use crate::{many, Document, Field, Kind, Look, Type};
use serde_json::{json, Value};

/// What each arrangement is told, and whether it must be.
const TOLD: &[(&str, &[(&str, bool)])] = &[
    (
        "gallery",
        &[
            ("of", true),
            ("picture", true),
            ("title", true),
            ("small", false),
            ("filter", false),
        ],
    ),
    (
        "page",
        &[
            ("picture", true),
            ("title", true),
            ("about", false),
            ("facts", false),
            ("list", false),
            ("steps", false),
        ],
    ),
    (
        "checklist",
        &[
            ("of", true),
            ("tick", true),
            ("title", true),
            ("group", false),
            ("note", false),
            ("right", false),
            ("filter", false),
        ],
    ),
    (
        "people",
        &[
            ("of", true),
            ("who", true),
            ("tick", true),
            ("title", true),
            ("note", false),
            ("pill", false),
            ("filter", false),
        ],
    ),
];

/// The boxes an arrangement stands for.
pub(crate) fn expand(j: &Json) -> Result<Json, String> {
    let Some(Json::Text(name)) = j.get("arrange") else {
        return Err("“arrange” must name an arrangement.".into());
    };
    let Some((_, told)) = TOLD.iter().find(|(n, _)| n == name) else {
        return Err(format!(
            "There is no arrangement “{name}”. There are gallery, page, checklist and people."
        ));
    };
    let Json::Named(given) = j else {
        unreachable!("it has a name in it")
    };
    if let Some((k, _)) = given
        .iter()
        .find(|(k, _)| k != "arrange" && !told.iter().any(|(t, _)| t == k))
    {
        return Err(format!("The {name} arrangement has no “{k}”."));
    }
    if let Some((k, _)) = told.iter().find(|(k, must)| *must && j.get(k).is_none()) {
        return Err(format!("The {name} arrangement needs “{k}”."));
    }
    let mut boxes = match name.as_str() {
        "gallery" => gallery(j)?,
        "page" => page(j)?,
        "checklist" => checklist(j)?,
        _ => people(j)?,
    };
    // the list in it is narrowed by those
    let filter = fields(j, "filter", json!({}))?;
    if let Some(list) = boxes["column"]
        .as_array_mut()
        .and_then(|all| all.iter_mut().find(|b| b.get("each").is_some()))
        .filter(|_| !filter.is_empty())
    {
        list["filter"] = Value::Array(filter);
    }
    Ok((&boxes).into())
}

fn text(j: &Json, name: &str) -> Result<Option<String>, String> {
    match j.get(name) {
        None => Ok(None),
        Some(Json::Text(t)) => Ok(Some(t.clone())),
        Some(v) => Err(format!("“{name}” is {}, and must name a field.", v.what())),
    }
}

/// A list of fields, each by its name or as a box of its own, all shown with `with`.
fn fields(j: &Json, name: &str, with: Value) -> Result<Vec<Value>, String> {
    let all = match j.get(name) {
        None => return Ok(Vec::new()),
        Some(Json::List(all)) => all,
        Some(v) => {
            return Err(format!(
                "“{name}” is {}, and must be a list of fields.",
                v.what()
            ))
        }
    };
    all.iter()
        .map(|f| {
            let mut b = with.as_object().cloned().unwrap_or_default();
            match f {
                Json::Text(t) => {
                    b.insert("text".into(), json!(t));
                }
                Json::Named(own) => {
                    for (k, v) in own {
                        b.insert(k.clone(), plain(v)?);
                    }
                }
                v => return Err(format!("“{name}” cannot hold {}.", v.what())),
            }
            Ok(Value::Object(b))
        })
        .collect()
}

/// The little that stands in a field's box: words, numbers, true and false.
fn plain(v: &Json) -> Result<Value, String> {
    Ok(match v {
        Json::Text(t) => json!(t),
        Json::Whole(n) => json!(n),
        Json::Bool(b) => json!(b),
        v => return Err(format!("A field's own setting cannot be {}.", v.what())),
    })
}

fn boxes(all: Vec<Option<Value>>) -> Value {
    Value::Array(all.into_iter().flatten().collect())
}

fn gallery(j: &Json) -> Result<Value, String> {
    let (of, picture, title) = (text(j, "of")?, text(j, "picture")?, text(j, "title")?);
    let small = fields(j, "small", json!({"as": "small", "ink": "soft"}))?;
    Ok(json!({"column": [
        {"row": [{"space": "name", "as": "display", "grow": true}, {"people": true}], "align": "centre", "gap": 3},
        {"each": of, "columns": 2, "gap": 4, "wide": {"columns": 4, "gap": 5}, "show": {"column": [
            {"when": picture, "show": {"picture": picture, "shape": "square", "corners": true}, "else":
                {"column": [{"text": title, "as": "title", "lines": 4}], "fill": "tint", "shape": "square", "corners": true, "pad": 4, "spread": "end"}},
            {"column": [
                {"when": picture, "show": {"text": title, "as": "heading", "lines": 2}},
                {"row": small, "gap": 2, "wrap": true}], "gap": 1}], "gap": 2}}],
        "gap": 5, "pad": 4, "wide": {"pad": 6, "gap": 6}}))
}

fn page(j: &Json) -> Result<Value, String> {
    let (picture, title) = (text(j, "picture")?, text(j, "title")?);
    let facts = fields(j, "facts", json!({"as": "small", "strong": true}))?;
    let words = json!({"column": boxes(vec![
        Some(json!({"text": title, "as": "display"})),
        text(j, "about")?.map(|a| json!({"text": a, "as": "body", "ink": "soft"})),
        (!facts.is_empty()).then(|| json!({"row": facts, "gap": 4, "wrap": true}))]), "gap": 3});
    let part = |name: &str, all: &[&str]| -> Result<Option<Vec<Option<String>>>, String> {
        let Some(l) = j.get(name) else {
            return Ok(None);
        };
        let Json::Named(given) = l else {
            return Err(format!(
                "“{name}” is {}, and must say what it is of.",
                l.what()
            ));
        };
        if let Some((k, _)) = given.iter().find(|(k, _)| !all.contains(&k.as_str())) {
            return Err(format!("“{name}” has no “{k}”."));
        }
        all.iter()
            .map(|k| text(l, k))
            .collect::<Result<_, _>>()
            .map(Some)
    };
    let list = part("list", &["say", "of", "text", "lead"])?.map(|l| {
        let lead = l[3].as_ref().map(|f| json!({"text": f, "as": "body", "strong": true, "width": 4}));
        json!({"when": l[1], "show": {"column": [{"say": l[0], "as": "title"}, {"each": l[1], "gap": 0, "show":
            {"row": boxes(vec![lead, Some(json!({"text": l[2], "as": "body", "grow": true}))]), "gap": 3, "pad": [2, 0], "line": "below"}}], "gap": 3}})
    });
    let steps = part("steps", &["say", "of", "text"])?.map(|s| {
        json!({"when": s[1], "show": {"column": [{"say": s[0], "as": "title"},
            {"each": s[1], "numbers": true, "gap": 4, "show": {"text": s[2], "as": "body"}}], "gap": 3}})
    });
    Ok(json!({"column": [
        {"picture": picture, "shape": "wide", "on": "narrow"},
        {"column": boxes(vec![Some(words.clone()), list.clone(), steps.clone()]), "gap": 6, "pad": 4, "on": "narrow"},
        {"row": [
            {"column": boxes(vec![Some(json!({"picture": picture, "shape": "square", "corners": true})), list]), "gap": 5, "width": 5},
            {"column": boxes(vec![Some(words), steps]), "gap": 6, "grow": true, "pad": [4, 0, 0, 0]}],
            "gap": 6, "pad": 6, "on": "wide", "most": "broad"}]}))
}

/// One line of a list with ticks: the tick, its words with a note under them, and `end`.
fn line(j: &Json, end: Option<Value>, more: Value) -> Result<Value, String> {
    let (tick, title) = (text(j, "tick")?, text(j, "title")?);
    let mut line = json!({"row": boxes(vec![
        Some(json!({"tick": tick, "size": 2})),
        Some(json!({"column": boxes(vec![
            Some(json!({"text": title, "as": "body", "strike": tick})),
            text(j, "note")?.map(|n| json!({"text": n, "as": "small", "ink": "soft"}))]), "gap": 0, "grow": true})),
        end]), "gap": 3, "pad": [2, 0], "align": "centre", "dim": tick});
    line.as_object_mut()
        .unwrap()
        .extend(more.as_object().cloned().unwrap_or_default());
    Ok(line)
}

fn checklist(j: &Json) -> Result<Value, String> {
    let (of, tick) = (text(j, "of")?, text(j, "tick")?);
    let right = text(j, "right")?.map(|r| json!({"text": r, "as": "small", "ink": "soft"}));
    let mut each = json!({"each": of, "done": tick, "then": "away", "gap": 0, "show": line(j, right, json!({"line": "below"}))?});
    if let Some(g) = text(j, "group")? {
        each.as_object_mut().unwrap().extend(
            json!({"group": g, "groupGap": 5, "wide": {"side": true, "groupGap": 5},
                "head": {"group": true, "as": "small", "strong": true, "ink": "colour"}})
            .as_object()
            .cloned()
            .unwrap(),
        );
    }
    Ok(json!({"column": [
        {"column": [
            {"row": [{"space": "name", "as": "display", "grow": true}, {"people": true}], "align": "centre"},
            {"progress": tick, "of": of, "as": "bar"}], "gap": 3},
        each], "gap": 5, "pad": 4, "wide": {"pad": 6, "gap": 6}}))
}

fn people(j: &Json) -> Result<Value, String> {
    let (of, who, tick) = (text(j, "of")?, text(j, "who")?, text(j, "tick")?);
    let pill = text(j, "pill")?.map(|p| json!({"pill": p}));
    Ok(json!({"column": [
        {"row": [{"space": "name", "as": "display", "grow": true}], "align": "centre"},
        {"each": of, "group": who, "done": tick, "gap": 0, "groupGap": 4, "wide": {"side": true, "groupGap": 4},
            "card": {"fill": "card", "corners": true, "pad": 4},
            "head": {"row": [{"person": "group", "as": "face", "size": 3}, {"person": "group", "as": "name", "grow": true}], "gap": 3, "align": "centre", "pad": [0, 0, 2, 0]},
            "show": line(j, pill, json!({}))?}],
        "gap": 5, "pad": 4, "wide": {"pad": 6, "gap": 6}}))
}

/// The look of a space that came with none. Its things stand in a gallery
/// where they have pictures, in a checklist where they are ticked, and else
/// on cards; one that has more to it than a line opens as a page.
///
/// Any document can be drawn: one whose names are such that no look can use
/// them, as with two fields of one name, shows as much as can be named.
pub fn guess(doc: &Document) -> String {
    let bare = || json!({"home": {"space": "name", "as": "display", "pad": 4}}).to_string();
    let named: Vec<&Kind> = doc
        .kinds
        .iter()
        .filter(|k| {
            doc.named(&k.name).is_some_and(|n| n.kind == k.kind)
                && k.title().is_none_or(|f| sure(k, f))
                && k.name != "look"
        })
        .collect();
    let within = |at: u64| -> Vec<&Kind> {
        let of = named.iter().filter(|k| k.within.contains(&at));
        of.take(4).copied().collect()
    };
    let top = within(0);
    if top.is_empty() {
        return bare();
    }
    let mut home = vec![
        json!({"row": [{"space": "name", "as": "display", "grow": true}, {"people": true}], "align": "centre", "gap": 3}),
    ];
    for k in &top {
        let list = all_of(k);
        home.push(if top.len() == 1 {
            list
        } else {
            json!({"when": k.name, "show": {"column": [{"say": upper(&many(&k.name)), "as": "title"}, list], "gap": 3}})
        });
    }
    let mut look = json!({
        // each application has a colour of its own, and keeps it
        "mood": {"colour": COLOURS[doc.name.bytes().fold(0, |n, b| (n * 31 + b as usize) % 8191) % COLOURS.len()]},
        "home": {"column": home, "gap": 5, "pad": 4, "wide": {"pad": 6, "gap": 6}, "most": "broad"},
    });
    for k in &named {
        let inside: Vec<&Kind> = within(k.kind)
            .into_iter()
            .filter(|i| i.kind != k.kind)
            .collect();
        if !inside.is_empty() || Of::new(k).more() {
            look["open"][&k.name] = one(k, &inside);
        }
    }
    known(&mut look);
    Some(look.to_string())
        .filter(|l| Look::read(l, doc).is_ok())
        .unwrap_or_else(bare)
}

/// Leaves out what a kind has no field for.
fn known(v: &mut Value) {
    match v {
        Value::Object(all) => {
            all.retain(|_, v| !v.is_null());
            all.values_mut().for_each(known);
        }
        Value::Array(all) => all.iter_mut().for_each(known),
        _ => {}
    }
}

const COLOURS: [&str; 8] = [
    "#3b62a8", "#1f7a5c", "#b0562f", "#77509a", "#0f7285", "#a63d5e", "#6d6c25", "#8a5a2b",
];

/// Whether a field's name is its alone, and so names it in a look.
fn sure(k: &Kind, f: &Field) -> bool {
    k.field(&f.name).is_some_and(|n| n.key == f.key)
}

/// A name as it stands at the head of something.
fn upper(name: &str) -> String {
    let mut c = name.chars();
    c.next()
        .map_or(String::new(), |f| f.to_uppercase().chain(c).collect())
}

/// A moment is said with its hour.
fn unit(f: &Field) -> Option<&'static str> {
    (f.ty == Type::Time).then_some("both")
}

/// How many facts stand on a line.
const FACTS: usize = 2;

/// What a kind's fields are good for, by their types.
struct Of<'a> {
    /// What one is called by; empty where nothing says it, and then the kind.
    title: &'a str,
    kind: &'a str,
    picture: Option<&'a str>,
    tick: Option<&'a str>,
    who: Option<&'a str>,
    /// Text beside the title, and numbers and days.
    words: Vec<&'a str>,
    facts: Vec<&'a Field>,
    /// All it could be narrowed by.
    filter: Vec<&'a str>,
}

impl Of<'_> {
    fn new(k: &Kind) -> Of<'_> {
        let all = || {
            k.fields
                .iter()
                .filter(|f| !f.list && sure(k, f) && f.name != crate::order::FIELD)
        };
        let of = |types: &[Type]| all().filter(|f| types.contains(&f.ty)).collect::<Vec<_>>();
        let first = |ty: Type| of(&[ty]).first().map(|f| f.name.as_str());
        let title = k.title().map_or("", |f| &f.name);
        let mut words: Vec<&str> = of(&[Type::Text]).iter().map(|f| f.name.as_str()).collect();
        words.retain(|w| *w != title);
        words.truncate(12);
        let filter = all().filter(|f| {
            f.name != title && matches!(f.ty, Type::Text | Type::Member | Type::Boolean)
        });
        Of {
            title,
            kind: &k.name,
            picture: first(Type::File),
            tick: first(Type::Boolean),
            who: first(Type::Member),
            facts: of(&[Type::Integer, Type::Day, Type::Time])
                .into_iter()
                .take(8)
                .collect(),
            filter: filter.map(|f| f.name.as_str()).take(4).collect(),
            words,
        }
    }

    /// What one is called, as words with these settings.
    fn called(&self, mut set: Value) -> Value {
        match self.title {
            "" => {
                set["say"] = json!(upper(self.kind));
                for w in ["strike", "lines"] {
                    set[w] = Value::Null;
                }
            }
            t => set["text"] = json!(t),
        }
        set
    }

    /// Whether there is more to one than its line says: it has a page then,
    /// and else is changed by a tap.
    fn more(&self) -> bool {
        self.tick.is_none()
            || self.picture.is_some()
            || self.words.len() > 1
            || self.facts.len() > FACTS
    }

    /// The little that is said of one where all are seen.
    fn small(&self) -> Option<Value> {
        let words = self
            .words
            .iter()
            .take(1)
            .map(|w| json!({"text": w, "as": "small", "ink": "soft", "lines": 2}));
        let facts = self.facts.iter().take(if self.picture.is_some() { 1 } else { FACTS }).map(|f| {
            json!({"text": f.name, "unit": unit(f), "before": format!("{} ", upper(&f.name)), "as": "small", "ink": "soft"})
        });
        let all: Vec<Value> = words.chain(facts).collect();
        (!all.is_empty()).then(|| json!({"row": all, "gap": 2, "wrap": true}))
    }

    fn face(&self) -> Option<Value> {
        self.who
            .map(|w| json!({"person": w, "as": "face", "size": 2}))
    }

    fn line(&self) -> Value {
        let tick = self.tick;
        json!({"row": boxes(vec![
            tick.map(|t| json!({"tick": t, "size": 2})),
            Some(json!({"column": boxes(vec![
                Some(self.called(json!({"as": "body", "strike": tick}))),
                self.small()]), "gap": 0, "grow": true})),
            self.face()]),
            "gap": 3, "pad": [2, 0], "align": "centre", "dim": tick, "line": "below"})
    }
}

/// All of a kind, on the first screen.
fn all_of(k: &Kind) -> Value {
    let of = Of::new(k);
    let mut list = if let Some(picture) = of.picture {
        json!({"each": k.name, "columns": 2, "gap": 4, "wide": {"columns": 4, "gap": 5}, "show": {"column": [
            {"when": picture, "show": {"picture": picture, "shape": "square", "corners": true}, "else":
                {"column": [of.called(json!({"as": "title", "lines": 4}))], "fill": "tint", "shape": "square", "corners": true, "pad": 4, "spread": "end"}},
            {"column": boxes(vec![
                Some(json!({"when": picture, "show": of.called(json!({"as": "heading", "lines": 2}))})),
                of.small()]), "gap": 1}], "gap": 2}})
    } else if let Some(tick) = of.tick {
        json!({"each": k.name, "done": tick, "then": "away", "gap": 0, "show": of.line()})
    } else {
        json!({"each": k.name, "gap": 3, "wide": {"columns": 2, "gap": 4}, "show": {"row": boxes(vec![
            Some(json!({"column": boxes(vec![Some(of.called(json!({"as": "heading"}))), of.small()]), "gap": 1, "grow": true})),
            of.face()]), "gap": 3, "align": "centre", "fill": "card", "corners": true, "pad": 4}})
    };
    if !of.filter.is_empty() {
        list["filter"] = json!(of.filter);
    }
    list
}

/// One thing opened, with all of it, and what is in it.
fn one(k: &Kind, inside: &[&Kind]) -> Value {
    let of = Of::new(k);
    let label = |f: &str| json!({"say": upper(f), "as": "small", "ink": "soft"});
    // a fact where it is known, under what it is
    let fact = |f: &str, b: Value| json!({"when": f, "show": {"column": [label(f), b], "gap": 0}});
    let facts: Vec<Value> = of
        .facts
        .iter()
        .map(|f| {
            fact(
                &f.name,
                json!({"text": f.name, "unit": unit(f), "as": "body", "strong": true}),
            )
        })
        .chain(
            of.who
                .map(|w| fact(w, json!({"person": w, "as": "both", "size": 1}))),
        )
        .chain(
            of.tick
                .map(|t| json!({"column": [label(t), {"tick": t, "size": 2}], "gap": 1})),
        )
        .collect();
    // what it is, over what it is called
    let what = json!({"say": upper(&k.name), "as": "small", "strong": true, "ink": "colour"});
    let called = of.called(json!({"as": "display"}));
    let mut words = vec![Some(match of.title {
        "" => called,
        _ => json!({"column": [what, called], "gap": 0}),
    })];
    // the first says what it is, and the rest say what they are
    words.extend(
        of.words
            .iter()
            .take(1)
            .map(|w| Some(json!({"text": w, "as": "large", "ink": "soft"}))),
    );
    words.push(
        (!facts.is_empty()).then(|| json!({"row": facts, "gap": 5, "wrap": true, "pad": [2, 0]})),
    );
    words.extend(of.words.iter().skip(1).map(|w| {
        Some(
            json!({"when": w, "show": {"column": [label(w), {"text": w, "as": "body"}], "gap": 0}}),
        )
    }));
    let words = json!({"column": boxes(words), "gap": 3});
    let lists = inside.iter().map(|i| {
        let line = Of::new(i).line();
        json!({"when": i.name, "show": {"column": [{"say": upper(&many(&i.name)), "as": "title"}, {"each": i.name, "gap": 0, "show": line}], "gap": 2}})
    });
    let all: Vec<Value> = std::iter::once(words).chain(lists).collect();
    let Some(picture) = of.picture else {
        return json!({"column": all, "gap": 6, "pad": 4, "wide": {"pad": 6}, "most": "reading"});
    };
    json!({"column": [
        {"picture": picture, "shape": "wide", "on": "narrow"},
        {"column": all.clone(), "gap": 6, "pad": 4, "on": "narrow"},
        {"row": [
            {"column": [{"picture": picture, "shape": "square", "corners": true}], "width": 5},
            {"column": all, "gap": 6, "grow": true, "pad": [2, 0, 0, 0]}],
            "gap": 6, "pad": 6, "on": "wide", "most": "broad"}]})
}
