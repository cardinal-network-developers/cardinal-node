//! Histories of the state tree as vectors (`vectors/state-*.json`): the
//! entries of a log and what the state after them is. Run with
//! `CARDINAL2_WRITE_VECTORS=1` to rewrite a file after an intentional
//! change; otherwise a test fails if its file differs from what this
//! implementation gives.

use cardinal_space::NodeId;
use serde_json::{json, Map, Value as Json};

use super::*;

/// What every such file says of its cases.
const HOW: &str = " Each case is a space's log. `entries` are its entries' signed objects, in log \
    order, the genesis first, every one of them to be taken for valid: they are signed by one \
    key, from the Ed25519 seed of 32 bytes 09, whoever their author is. The genesis names the \
    owner, 32 bytes 01, an admin, 32 bytes 02, and a writer, 32 bytes 03. `initial`, where it \
    is there, is the canonical state the space starts from. `accepted` says of each entry, in \
    the same order, whether it is accepted for state. `nodes` are the nodes the case is about, \
    and `canonical` the canonical state after every entry (state.md#canonical-state). A case \
    whose name ends in `(1)` has another ending in `(2)`: the same history with other times, \
    and so other ids, by which two concurrent entries come in the other order.";

pub struct Vectors {
    name: &'static str,
    description: String,
    cases: Vec<Json>,
    more: Map<String, Json>,
}

pub type Named = Vec<(&'static str, NodeId)>;

impl Vectors {
    pub fn new(name: &'static str, description: &str) -> Vectors {
        Vectors {
            name,
            description: format!("{description}{HOW}"),
            cases: Vec::new(),
            more: Map::new(),
        }
    }

    /// The state after the whole of `l`, and what it says of `named`.
    pub fn case(&mut self, name: &str, what: &str, l: &Log, named: &Named) -> &mut Json {
        let st = l.state();
        let order = l.dag.log_order();
        let entry = |x: &EntryId| hex::encode(l.dag.get(x).unwrap().encode());
        let node = |(name, id): &(&str, NodeId)| {
            let n = st.node(id).expect("a node");
            json!({
                "name": name,
                "id": hex::encode(id),
                "deleted": n.deleted,
                "delete_conflict": n.delete_conflict,
            })
        };
        let canonical = st.canonical();
        let mut case = json!({
            "name": name,
            "what": what,
            "profile": match l.profile {
                Profile::Core(n) => n,
                Profile::Named(_) => panic!("a core profile"),
            },
            "entries": order.iter().map(entry).collect::<Vec<_>>(),
            "accepted": order.iter().map(|x| st.is_accepted(x)).collect::<Vec<_>>(),
            "nodes": named.iter().map(node).collect::<Vec<_>>(),
            "canonical_text": canonical.to_string(),
            "canonical": hex::encode(canonical.encode()),
        });
        if let Some(from) = &l.initial {
            case["initial"] = json!(hex::encode(from.canonical().encode()));
        }
        self.cases.push(case);
        self.cases.last_mut().unwrap()
    }

    /// One history twice, by which of two concurrent entries comes first
    /// in log order.
    pub fn both(
        &mut self,
        name: &str,
        what: &str,
        history: impl Fn(u64) -> (Log, Named, [EntryId; 2]),
    ) {
        for (n, first) in [(1, true), (2, false)] {
            let (l, named, _) = (1..)
                .map(&history)
                .find(|(l, _, [a, b])| {
                    let at = |x| l.dag.log_order().iter().position(|y| y == x);
                    (at(a) < at(b)) == first
                })
                .unwrap();
            self.case(&format!("{name} ({n})"), what, &l, &named);
        }
    }

    /// Something beside the cases.
    pub fn more(&mut self, name: &str, value: Json) {
        self.more.insert(name.into(), value);
    }

    fn text(self) -> String {
        let mut file = self.more;
        file.insert("description".into(), json!(self.description));
        file.insert("cases".into(), json!(self.cases));
        serde_json::to_string_pretty(&Json::Object(file)).unwrap() + "\n"
    }

    pub fn write_to(self, path: &std::path::Path) {
        std::fs::write(path, self.text()).unwrap();
    }

    pub fn check(self) {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../vectors")
            .join(self.name);
        if std::env::var_os("CARDINAL2_WRITE_VECTORS").is_some() {
            self.write_to(&path);
            return;
        }
        let text = self.text();
        let there = std::fs::read_to_string(&path).unwrap_or_default();
        assert!(
            there == text,
            "{} is out of date with the implementation: run with CARDINAL2_WRITE_VECTORS=1",
            path.display()
        );
    }
}
