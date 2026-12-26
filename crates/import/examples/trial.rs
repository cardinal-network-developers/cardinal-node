//! The trial of the import, by hand: `question <application> [note]` prints the
//! text to copy, `rows <application> <answer> [pages]` what an answer makes, one
//! line for each thing, to hold against what it should be, and
//! `space <application> <answer> [pages]` the same as a window has it, in JSON.

use look::Value;
use std::io::Write;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let app = look::library()
        .into_iter()
        .find(|a| a.doc.name.eq_ignore_ascii_case(&args[1]))
        .expect("an application there is");
    let form = import::Form::of(&app.encoded).expect("one that can be asked for");
    let mut out = std::io::stdout().lock();
    if args[0] == "question" {
        let note = args.get(2).map_or("", String::as_str);
        return write!(out, "{}", form.question(note)).unwrap();
    }
    let text = std::fs::read_to_string(&args[2]).unwrap();
    let many = args.get(3).and_then(|n| n.parse().ok()).unwrap_or(9);
    let a = match form.read(&[&text]) {
        Ok(a) => a,
        Err(e) => return writeln!(out, "WRONG {}", e.why).unwrap(),
    };
    let laid = a.things(
        &import::Pages {
            many,
            named: vec![],
        },
        1_798_000_000_000,
    );
    if args[0] == "space" {
        return serde_json::to_writer(out, &laid.things).unwrap();
    }
    for t in &laid.things {
        let k = app.doc.kind(t.kind).unwrap();
        let mut all = vec![k.name.clone()];
        for f in &k.fields {
            let v = match t.get(f.key) {
                Some(Value::Text(v)) if f.name != "order" => v.clone(),
                Some(Value::Number(n)) => n.to_string(),
                Some(Value::File(v)) => v.clone(),
                _ => continue,
            };
            all.push(format!("{}={v}", f.name));
        }
        writeln!(out, "{}", all.join("\t")).unwrap();
    }
    for (what, all) in [
        ("SUMMARY", a.summary(&laid)),
        ("REPEATS", a.repeats()),
        ("UNSURE", a.unsure.clone()),
        ("PASSED", a.passed_over.clone()),
        ("ODD", a.odd.clone()),
        (
            "AT",
            a.faults
                .iter()
                .map(|f| format!("{}: {}", f.0, f.1))
                .collect(),
        ),
        ("MISSING", laid.missing.clone()),
        ("CUT", a.go_on.clone().into_iter().collect()),
    ] {
        for w in all {
            writeln!(out, "{what} {w}").unwrap();
        }
    }
}
