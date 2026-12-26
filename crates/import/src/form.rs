//! The text to copy: what an application holds, and how to write it down.
//!
//! It is made from the application's document and nothing else, so it works
//! for one that nobody has thought of yet. What a document can say of an
//! import, it says by what it calls its fields, as it does with `order`:
//!
//! | A field | is |
//! |---|---|
//! | `repeat`, text | its kind's things can be repeated: which time it is, which Cardinal writes |
//! | `until`, text, and `loop`, an integer, beside it | they can go round until something is reached |
//! | `lap` and `laps`, integers | how often it was done, and about how many times there will be |
//! | `name`, text, in such a kind | may name several at once: "Rows 8 to 14" |
//! | `page`, a file | the page a thing stands on |
//!
//! and a kind called `page` with a file in it, that goes in another, is where
//! the pages are kept. One called `section`, that goes in one that can be
//! repeated, is a part of a row where stitch patterns stand side by side.

use look::{order, Document, Field, Kind, Type};
use std::fmt::Write;

/// What an application's things look like, as a model is asked for them.
#[derive(Clone, Debug)]
pub struct Form {
    pub doc: Document,
    pub(crate) sentence: String,
    pub(crate) words: String,
}

/// A field by its name and type, where its kind has one: of a text, one that
/// is written, and not one of some choices.
pub(crate) fn field<'a>(k: &'a Kind, name: &str, ty: Type) -> Option<&'a Field> {
    k.field(name)
        .filter(|f| f.ty == ty && !f.list && f.choices.is_empty())
}

/// How a field is given, in words for the agent.
pub(crate) fn given(k: &Kind, f: &Field) -> String {
    let always = Some(f) == k.title();
    if !f.choices.is_empty() {
        let end = if always { ". Always given" } else { "" };
        let all = f.choices.join(" | ");
        return format!("one of these, as it stands here: {all}{end}");
    }
    let is = match f.ty {
        Type::Integer => "a whole number, digits alone; of a range, the first",
        Type::Time | Type::Day => "a day, as 2026-12-24",
        Type::File => "the number of the page with the best picture of it, if one has",
        _ if always => "text, always given",
        _ => "text",
    };
    is.into()
}

/// Whether things of a kind may be repeated.
pub(crate) fn repeats(k: &Kind) -> bool {
    field(k, "repeat", Type::Text).is_some()
}

/// Whether they may be repeated until something is reached.
pub(crate) fn untils(k: &Kind) -> bool {
    repeats(k)
        && field(k, "until", Type::Text).is_some()
        && field(k, "loop", Type::Integer).is_some()
}

/// The field a page is kept in, of the kind that is for pages.
pub(crate) fn keeps_pages(k: &Kind) -> Option<&Field> {
    let file = |f: &&Field| f.ty == Type::File && !f.list;
    (k.name == "page" && !k.within.contains(&0))
        .then(|| k.fields.iter().find(file))
        .flatten()
}

/// Whether a model is asked for this field. A tick is the person's to make,
/// and a member is nobody a model could know.
pub(crate) fn asked(k: &Kind, f: &Field) -> bool {
    let ours = f.name == order::FIELD
        || f.name == "page" && f.ty == Type::File
        || repeats(k)
            && ["repeat", "until", "loop", "lap", "laps", "mine"].contains(&f.name.as_str());
    let may = matches!(
        f.ty,
        Type::Text | Type::Integer | Type::Time | Type::Day | Type::File
    );
    may && !f.list && !ours
}

/// How the text to copy begins, and how it ends.
const BEGINS: &str =
    "I give you some pages: a PDF, photos or text. Copy what is on them into the form below,";
const ENDS: &str = "A picture field then has the file's name.";

/// What was pasted, without the text that was given to the model, where a
/// whole conversation was copied. None where there is nothing but that text.
pub(crate) fn past_the_question(pasted: &str) -> Option<&str> {
    if !pasted.contains(BEGINS) {
        return Some(pasted);
    }
    let after = pasted.rfind(ENDS).map(|at| &pasted[at + ENDS.len()..]);
    after.filter(|a| a.contains('['))
}

impl Form {
    /// Of an application's document, in its encoding. None for one that
    /// cannot be read, or has nothing a model could give.
    pub fn of(encoded: &[u8]) -> Option<Form> {
        let (sentence, words) = Document::said(encoded)?;
        let form = Form {
            doc: Document::decode(encoded)?,
            sentence,
            words,
        };
        let some = form.kinds().any(|k| k.within.contains(&0));
        some.then_some(form)
    }

    /// The kinds a model is asked for.
    pub(crate) fn kinds(&self) -> impl Iterator<Item = &Kind> {
        let some = |k: &&Kind| {
            k.name != "look"
                && k.name != "section"
                && keeps_pages(k).is_none()
                && k.title().is_some()
                && k.fields.iter().any(|f| asked(k, f))
        };
        self.doc.kinds.iter().filter(some)
    }

    /// The kinds that can be repeated.
    pub(crate) fn repeated(&self) -> Vec<&Kind> {
        self.kinds().filter(|k| repeats(k)).collect()
    }

    /// The kind that can have sections side by side, and that of a section: one
    /// called `section`, with words, in one that can be repeated.
    pub(crate) fn sections(&self) -> Option<(&Kind, &Kind)> {
        let section = self
            .doc
            .kinds
            .iter()
            .find(|k| k.name == "section" && k.title().is_some())?;
        let row = self
            .doc
            .kinds
            .iter()
            .find(|k| section.within.contains(&k.kind) && repeats(k))?;
        Some((row, section))
    }

    /// What the document says each thing means, but for the lines about
    /// fields nobody is asked for.
    fn meaning(&self) -> String {
        let kinds: Vec<&Kind> = self.kinds().collect();
        let is_asked = |w: &str| {
            kinds
                .iter()
                .any(|k| k.name == w || k.fields.iter().any(|f| f.name == w && asked(k, f)))
        };
        let known = |w: &str| {
            let k = &self.doc.kinds;
            k.iter().any(|k| k.name == w || k.field(w).is_some())
        };
        let of_ours = |line: &&str| {
            // "Done, finished: ticked when it is."
            let Some((head, _)) = line.split_once(':') else {
                return false;
            };
            let head = head.to_lowercase();
            let mut said = head.split([',', ' ']).filter(|w| !w.is_empty());
            let Some(first) = said.next().filter(|w| known(w)) else {
                return false;
            };
            let kind = self.doc.named(first).is_some();
            !is_asked(first) && (kind || !said.any(is_asked))
        };
        let lines = self.words.lines().filter(|l| !of_ours(l));
        lines.collect::<Vec<_>>().join("\n")
    }

    /// The text to copy. `note` is what the person wants to have said, such as
    /// the size they make: the one thing in it that is theirs.
    pub fn question(&self, note: &str) -> String {
        let mut t = String::new();
        let kinds: Vec<&Kind> = self.kinds().collect();
        let again = kinds.iter().any(|k| repeats(k));
        let until = kinds.iter().any(|k| untils(k));
        let note = note.split_whitespace().collect::<Vec<_>>().join(" ");
        let _ = write!(
            t,
            "{BEGINS} for an app of mine that reads this form. Read all the pages before you \
             begin.\n\n\
             WHAT IT IS FOR\n{}: {}\n{}\n\n",
            self.doc.name,
            self.sentence,
            self.meaning()
        );
        t.push_str(
            "THE FORM\n\
             Lines of plain text, all in one code block. No JSON, no table, no other marks.\n",
        );
        let _ = writeln!(
            t,
            "- The first line is [cardinal: {}] and the last is [end].",
            self.doc.name
        );
        t.push_str(
            "- A name in square brackets on a line of its own begins a new thing. Its fields \
             come under it, one to a line: the field, a colon, the value.\n\
             - A value stays on one line, however long. Leave out a field the pages say nothing \
             about.\n\
             - [page: 2] on a line of its own says that what follows stands on page 2. Give it \
             before the first thing, and again whenever the page changes. Count a PDF's pages \
             from 1, whatever is printed on them, and photos in the order you got them.\n",
        );
        if again {
            t.push_str(
                "- Everything stands in the order it is done, whatever the order on the pages: \
                 casting on before the first row.\n",
            );
        }
        if let Some(part) = shared(&kinds) {
            let _ = writeln!(
                t,
                "- [{part}: …] on a line of its own gives everything after it that {part}, until \
                 the next such line. Do not write {part} under each."
            );
        }
        t.push_str("\nTHE THINGS\n");
        for k in &kinds {
            let _ = writeln!(t, "[{}]{}", k.name, self.goes(k));
            for f in k.fields.iter().filter(|f| asked(k, f)) {
                if shared(&kinds) == Some(&f.name) {
                    continue;
                }
                let is = given(k, f);
                let _ = writeln!(t, "  {}: {is}", f.name);
            }
        }
        if again {
            t.push_str(
                "\nREPEATS\n\
                 Do not write repeated things out, and do not count them up. Write them once, \
                 between two lines:\n\
                 [repeat 4 times]\n…\n[end repeat]\n\
                 - The number is how often they are done in all, the first time included. “Work \
                 rows 5 to 8, then repeat them 3 more times” is 4 times.\n\
                 - A repeat may stand inside another.\n",
            );
            if let Some(k) = kinds.iter().find(|k| repeats(k)) {
                let _ = writeln!(
                    t,
                    "- “Work 16 rows in rib”, with no more said about the rib, is 16 times with one \
                     [{0}] in it, and not one [{0}]: each is ticked off by itself.",
                    k.name
                );
            }
            if until {
                t.push_str(
                    "- Where the pages give no number but something to reach, say that: \
                     [repeat until it measures 30 cm] … [end repeat]. Where they give both, take \
                     the number.\n",
                );
            }
            t.push_str(
                "- If numbered ones in a row all have the same words, one is enough, with the \
                 numbers in its name: name: Rounds 8 to 14. One of them that has something of its \
                 own, such as another colour at its end, is written by itself.\n\
                 - What is told once for several that are not in a row (“purl all even rows”) \
                 goes in each place it is done, in the order it is done, with the number it has \
                 there.\n\
                 - “Repeat these 2 rows 3 more times, with 2 stitches fewer each time” is no \
                 repeat, for the words change: write each one out, with its own number and its \
                 own words.\n\
                 - “As before” or “like the first” is no help on a small screen: write out what \
                 it stands for.\n\
                 - A repeat inside one line, such as *k2, p2* to the end, stays as it is.\n",
            );
            if let Some(part) = shared(&kinds) {
                let _ = writeln!(
                    t,
                    "- What is made twice, such as two sleeves alike, is a repeat with its \
                     [{part}: …] line inside. For every other repeat that line comes before it."
                );
            }
        }
        if self.sections().is_some() {
            t.push_str(SIDE);
        }
        t.push_str("\nEXAMPLE, of the form only\n```\n");
        t.push_str(&self.example(&kinds));
        t.push_str("```\n\nRULES\n");
        t.push_str(
            "- Copy it word for word, in its own language, with its own abbreviations and \
             numbers. Do not improve, shorten, translate or explain. Leave nothing out.\n",
        );
        match note.is_empty() {
            true => t.push_str(
                "- If the pages have several sizes or versions, as 42 (46, 50), I want one, \
                 with only its numbers. If I have not said which, ask me and wait.\n",
            ),
            false => {
                let _ = writeln!(
                    t,
                    "- If the pages have several sizes or versions, as 42 (46, 50), give one, \
                     with only its numbers.\n- I want: {note}"
                );
            }
        }
        t.push_str(
            "- Do not guess. For what you cannot read or are not sure of, add a line such as \
             [unsure: Row 12, the last number is blurred] where it is. What is \
             crossed out, leave out, and tell me with [unsure: …].\n",
        );
        if again {
            t.push_str(
                "- What stands only in a chart or a drawing, do not read out. Name the line of \
                 the chart to follow (“Work row 3 of chart A”), so that I look at the page.\n",
            );
        }
        t.push_str(
            "- If it gets too long for one answer, stop after a whole line. I will ask you to go \
             on.\n\
             - If you can hand me files, you may give a zip instead, with this as answer.txt and \
             the pictures you cut from the pages. ",
        );
        t.push_str(ENDS);
        t.push('\n');
        t
    }

    fn goes(&self, k: &Kind) -> String {
        let named = |n: &u64| Some(format!("[{}]", self.doc.kind(*n)?.name));
        let under: Vec<String> = k.within.iter().filter_map(named).collect();
        match under.is_empty() {
            true => String::new(),
            false => format!(" goes after the {} it belongs to", under.join(" or ")),
        }
    }

    fn example(&self, kinds: &[&Kind]) -> String {
        let mut t = format!("[cardinal: {}]\n[page: 1]\n", self.doc.name);
        let some = |t: &mut String, k: &Kind, name: &str, words: &str| {
            let _ = writeln!(t, "[{}]", k.name);
            let title = k.title().map(|f| f.name.as_str());
            if !name.is_empty() && title != Some("name") {
                let _ = writeln!(t, "name: {name}");
            }
            let _ = writeln!(t, "{}: {words}", title.unwrap_or("name"));
        };
        let Some(top) = kinds.iter().find(|k| k.within.contains(&0)) else {
            return t;
        };
        some(&mut t, top, "", "…");
        for k in kinds.iter().filter(|k| k.within.contains(&top.kind)) {
            if !repeats(k) {
                some(&mut t, k, "", "…");
                continue;
            }
            let part = shared(kinds).filter(|p| k.field(p).is_some());
            if let Some(part) = part {
                let _ = writeln!(t, "[{part}: Border]");
            }
            some(&mut t, k, "", "…");
            t.push_str("[repeat 4 times]\n");
            some(&mut t, k, "Row 1", "…");
            some(&mut t, k, "Rows 2 to 4", "…");
            t.push_str("[end repeat]\n[page: 2]\n");
            if let Some(part) = part {
                let _ = writeln!(t, "[{part}: Middle]");
            }
            if untils(k) {
                t.push_str("[repeat until it measures 30 cm]\n");
                some(&mut t, k, "Row 17", "…");
                some(&mut t, k, "Row 18", "…");
                t.push_str("[end repeat]\n");
            }
        }
        t.push_str("[end]\n");
        t
    }
}

/// How stitch patterns side by side are given. It is the one part of the text
/// that is about yarn, and stands only where an application has sections.
pub(crate) const SIDE: &str = "
SIDE BY SIDE
Some patterns give a few stitch patterns, each with rows of its own, and work them beside each \
other across every row. Do not join them: my app does that. Give each stitch pattern once, and \
then what stands beside what:
[stitch pattern: Leaf]
repeats: 8 rows
[row]
name: Row 1
words: …
[row]
name: Row 2 and all WS rows
words: …
[end stitch pattern]
…
[across]
use: Garter, 6 stitches
use: Leaf, 21 stitches, called Left leaf
use: Garter, 6 stitches
until: it measures about 40 cm
ending: Row 8 of Leaf
[end across]
- Inside a [stitch pattern], “Row 2 and all WS rows”, “Rows 2 and 4” and “Rep Row 1” stay as they \
are: my app works them out.
- There is one use line for every section, in the order the pattern gives them, also when the same \
one comes again. “called” is only for one that has a name of its own there.
- One stitch pattern worked in two widths, with numbers as 4 (6), is written once, with those \
numbers as they are. Say in its use line which are meant: use: Leaf, 27 stitches, second number.
- The rows that are worked across are given with rows: 60, or with until: and what is to be reached. \
ending: is for a pattern that says on which row to stop.
- The first row across is Row 1 of each. A row before it that the pattern writes in full is a [row]. \
One that only says to begin with Row 1 of each is left out.
- [across] with one use line is for some rows of one stitch pattern: “Work 10 rows in Garter” is \
use: Garter, 33 stitches, and rows: 10.
- A border before or after the rows across is a part of its own, and so are they: \
[part: First border], [part: Middle], [part: Last border].
- worked: in the round is added where it is not worked back and forth.
- A pattern that has nothing side by side needs none of this.
";

/// The field that is given once for all that follow: `part`, of a kind that
/// can be repeated.
pub(crate) fn shared<'a>(kinds: &[&'a Kind]) -> Option<&'a String> {
    let has = |k: &&&Kind| repeats(k) && field(k, "part", Type::Text).is_some();
    let k = kinds.iter().find(has)?;
    k.field("part").map(|f| &f.name)
}
