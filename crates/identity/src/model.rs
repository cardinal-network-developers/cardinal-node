//! Abstract entries, input facts, and evaluation of identity logs and
//! spaces: a faithful port of `core/model/world.py`.
//!
//! Entries here are plain records with symbols for ids and keys, exactly
//! the abstraction the model uses. Real entries ([`crate::entry`]) are
//! converted to these, so the facts the normative rules read are derived
//! by one piece of code, and the differential tests compare that code
//! against `world.py` on the fuzzer's histories.
//!
//! Costs: the graph facts (`anc`, `conc`, `later`) are quadratic in the
//! number of entries of a log, as in the model. That is fine for identity
//! logs, which are small. Spaces are judged natively in `cardinal-space`,
//! one entry at a time; the `space` program here is what that evaluation is
//! tested against.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::rc::Rc;

use crate::datalog::{evaluate, identity_program, space_program, Facts, Symbols, Val};

/// A symbol in a [`World`]'s table.
pub type Sym = u32;

/// An op, as `world.py` models it, plus a few the model leaves out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Op {
    /// `add_key`: power 1 device, 2 admin, 3 root.
    Add {
        /// The key.
        key: Sym,
        /// Its power.
        power: i64,
        /// The algorithm field 7 names, for a device or admin key: `None`
        /// for the base's, which every device has, and for a root, whose
        /// algorithm is fixed (D183).
        alg: Option<Sym>,
    },
    /// `remove_key`.
    Rem {
        /// The key.
        key: Sym,
    },
    /// `set_recovery`.
    Policy {
        /// The policy it changes (`None` in genesis).
        changes: Option<Sym>,
        /// Guardians known to the verifier (in the model, all of them; for
        /// real entries, those revealed by acting).
        guardians: Vec<Sym>,
        /// How many guardians the policy names.
        slots: usize,
        /// The threshold.
        threshold: i64,
        /// The controller of a policy naming no guardians.
        controller: Option<Sym>,
    },
    /// `recover`.
    Recover {
        /// The new root.
        root: Sym,
        /// Keys kept.
        keeps: Vec<Sym>,
        /// The policy it acts under.
        policy: Sym,
    },
    /// A guardian's `confirm` of a decision in another log.
    Confirm {
        /// The decision.
        decision: Sym,
    },
    /// A guardian's `endorse` (the guardian persona's root, D186; no
    /// effect).
    Endorse,
    /// `set_encryption_key`.
    Sek,
    /// `wrap` (admin or root; no effect).
    Wrap,
    /// `object` (advisory).
    Object,
    /// `set_protocol`: changes nothing these rules read, and needs admin
    /// power. There are no extensions (D104).
    Protocol,
    /// `add_space_key` (D136): changes nothing these rules read; admin and
    /// root keys may write it, and any key for itself. Alone in its entry.
    SpaceKey {
        /// The key it lists a space key for (field 1).
        key: Sym,
    },
    /// A malformed op (not in the model): no power may sign it.
    Invalid,
    /// `start`: genesis only.
    Start {
        /// The space this one succeeds, if it names one.
        succeeds: Option<Sym>,
        /// Its cut: entries of the space it succeeds.
        cut: Vec<Sym>,
        /// Whether it is written as the model writes one: no old space and
        /// no cut, or both (`("start",)` or `("start", OLD, CUT)`).
        formed: bool,
    },
    /// The space suite a genesis names (protocol record field 3, D136):
    /// genesis only, exactly once.
    Suite {
        /// The suite.
        suite: Sym,
    },
    /// `add_member`.
    AddMember {
        /// The member identity.
        member: Sym,
        /// Role 0 reader, 1 writer, 2 admin; 3 owner, which only a genesis
        /// gives, and only to its own author.
        role: i64,
    },
    /// `leave`: a member's statement; changes no validity.
    Leave,
    /// `succeed`, naming the successor space.
    Succeed {
        /// The successor.
        successor: Sym,
        /// The new owner, where the space is handed on (field 5, D334).
        new_owner: Option<Sym>,
    },
    /// `keep`.
    Keep {
        /// The removed key.
        key: Sym,
        /// Entries listed.
        entries: Vec<Sym>,
        /// The listed entries only, not what they build on (field 4, D338).
        alone: bool,
    },
    /// Application data; writers and up.
    App,
    /// A member's own reach node; anyone.
    Reach,
}

impl Op {
    /// The model's op name (`op_name` in `world.py`).
    pub fn name(&self) -> &'static str {
        match self {
            Op::Add { .. } => "add",
            Op::Rem { .. } => "rem",
            Op::Policy { .. } => "policy",
            Op::Recover { .. } => "recover",
            Op::Confirm { .. } => "confirm",
            Op::Endorse => "endorse",
            Op::Sek => "sek",
            Op::Wrap => "wrap",
            Op::Object => "object",
            Op::Protocol => "protocol",
            Op::SpaceKey { .. } => "spacekey",
            Op::Invalid => "invalid",
            Op::Start { .. } => "start",
            Op::Suite { .. } => "suite",
            Op::AddMember { .. } => "add_member",
            Op::Leave => "leave",
            Op::Succeed { .. } => "succeed",
            Op::Keep { .. } => "keep",
            Op::App => "app",
            Op::Reach => "reach",
        }
    }
}

/// Which ops a key of each power may sign, decisions excepted (`ALLOWED`).
fn allowed(power: i64, name: &str) -> bool {
    match power {
        3 => matches!(
            name,
            "add"
                | "rem"
                | "sek"
                | "object"
                | "confirm"
                | "policy"
                | "protocol"
                | "wrap"
                | "endorse"
                | "spacekey"
        ),
        // `endorse` and `confirm` only at root power (D186)
        2 => matches!(
            name,
            "add" | "rem" | "sek" | "object" | "protocol" | "wrap" | "spacekey"
        ),
        _ => false,
    }
}

/// Which space ops each role may write (`ROLE_OPS`). `start` is in none of
/// them: only a genesis holds one, and a genesis is judged by its shape.
fn role_allows(role: i64, name: &str) -> bool {
    match role {
        3 => matches!(
            name,
            "add_member" | "succeed" | "leave" | "keep" | "app" | "reach"
        ),
        2 => matches!(name, "add_member" | "leave" | "keep" | "app" | "reach"),
        1 => matches!(name, "leave" | "keep" | "app" | "reach"),
        0 => matches!(name, "leave" | "keep" | "reach"),
        _ => false,
    }
}

/// An abstract entry of an identity log or a space.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Its id.
    pub id: Sym,
    /// The identity id or space id.
    pub log: Sym,
    /// Parent ids.
    pub parents: Vec<Sym>,
    /// The signing key.
    pub signer: Sym,
    /// Ops.
    pub ops: Vec<Op>,
    /// Spaces only: the author identity.
    pub author: Option<Sym>,
    /// Spaces only: the cited head of the author's identity log.
    pub head: Option<Sym>,
}

type CacheKey = (Sym, Vec<Sym>, Option<Vec<Sym>>);

/// The algorithms a device's software has, as the model names them
/// (`algs` in `world.py`): `None` is a device that has every one named.
/// The base's is had by every device, so an [`Op::Add`] whose `alg` is
/// `None` is never of an algorithm it lacks.
pub type Algs<'a> = Option<&'a BTreeSet<Sym>>;

/// Whether a device with `algs` lacks the algorithm of the key `op` adds
/// (`key_alg` in `world.py`): only a device or admin key names one.
fn lacks(algs: Algs, op: &Op) -> bool {
    match (algs, op) {
        (
            Some(has),
            Op::Add {
                power,
                alg: Some(a),
                ..
            },
        ) => *power < 3 && !has.contains(a),
        _ => false,
    }
}

/// A global set of entries across logs.
pub struct World {
    symbols: Symbols,
    entries: HashMap<Sym, Entry>,
    /// Entries whose protocol record names a base this software does not
    /// know: a genesis's, or a `set_protocol`'s. The model itself has one
    /// base; real logs mark these so that a guardian's log moved to another
    /// base is held as of a confirmation ([`World::mark_unknown_base`]).
    unknown_base: HashSet<Sym>,
    order: Vec<Sym>,
    none: Sym,
    cache: RefCell<HashMap<CacheKey, Rc<IdentityResult>>>,
    active: RefCell<Vec<CacheKey>>,
}

/// An error adding an entry to a [`World`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WorldError {
    /// An entry with this id is already present.
    Duplicate,
    /// A parent is missing, or in another log.
    MissingParent,
    /// A confirmation names an entry that is not present.
    MissingRef,
}

impl World {
    /// An empty world.
    pub fn new() -> World {
        let mut symbols = Symbols::new();
        let none = symbols.intern("\u{0}None");
        World {
            symbols,
            entries: HashMap::new(),
            unknown_base: HashSet::new(),
            order: Vec::new(),
            none,
            cache: RefCell::new(HashMap::new()),
            active: RefCell::new(Vec::new()),
        }
    }

    /// Interns a symbol. Must not be called after evaluation starts
    /// (evaluation results are cached).
    pub fn sym(&mut self, s: &str) -> Sym {
        self.symbols.intern(s)
    }

    /// The symbol for `s`, if interned.
    pub fn get_sym(&self, s: &str) -> Option<Sym> {
        self.symbols.get(s)
    }

    /// The text of a symbol.
    pub fn name(&self, s: Sym) -> &str {
        self.symbols.name(s)
    }

    /// The symbol table.
    pub fn symbols(&self) -> &Symbols {
        &self.symbols
    }

    /// The symbol standing for Python's `None`.
    pub fn none(&self) -> Sym {
        self.none
    }

    /// Marks entry `x` as one whose protocol record names a base this
    /// software does not know (`evolution.md#a-base-a-device-does-not-know`).
    /// Must be called before evaluation starts.
    pub fn mark_unknown_base(&mut self, x: Sym) {
        self.unknown_base.insert(x);
    }

    /// Adds an entry. Its parents, in the same log, and the decisions it
    /// confirms must already be present.
    pub fn put(&mut self, e: Entry) -> Result<(), WorldError> {
        if self.entries.contains_key(&e.id) {
            return Err(WorldError::Duplicate);
        }
        for p in &e.parents {
            match self.entries.get(p) {
                Some(pe) if pe.log == e.log => {}
                _ => return Err(WorldError::MissingParent),
            }
        }
        for r in refs(&e) {
            if !self.entries.contains_key(&r) {
                return Err(WorldError::MissingRef);
            }
        }
        self.order.push(e.id);
        self.entries.insert(e.id, e);
        self.cache.borrow_mut().clear();
        Ok(())
    }

    /// The entry with id `x`.
    pub fn entry(&self, x: Sym) -> Option<&Entry> {
        self.entries.get(&x)
    }

    /// Every entry id, in insertion order.
    pub fn ids(&self) -> &[Sym] {
        &self.order
    }

    /// Every entry id, as a set.
    pub fn all(&self) -> BTreeSet<Sym> {
        self.order.iter().copied().collect()
    }

    /// The ids of the entries of log `log`.
    pub fn log_ids(&self, log: Sym) -> BTreeSet<Sym> {
        self.order
            .iter()
            .copied()
            .filter(|x| self.entries[x].log == log)
            .collect()
    }

    /// The causal closure of `ids`: parents, and decisions confirmed.
    pub fn closure(&self, ids: impl IntoIterator<Item = Sym>) -> BTreeSet<Sym> {
        let mut out = BTreeSet::new();
        let mut todo: Vec<Sym> = ids.into_iter().collect();
        while let Some(x) = todo.pop() {
            if out.contains(&x) {
                continue;
            }
            let Some(e) = self.entries.get(&x) else {
                continue;
            };
            out.insert(x);
            todo.extend(e.parents.iter().copied());
            todo.extend(refs(e));
        }
        out
    }
}

impl Default for World {
    fn default() -> World {
        World::new()
    }
}

/// Cross-log references: a confirmation names its decision; a successor's
/// genesis names the space it succeeds and its cut.
fn refs(e: &Entry) -> impl Iterator<Item = Sym> + '_ {
    e.ops.iter().flat_map(|op| match op {
        Op::Confirm { decision } => vec![*decision],
        Op::Start {
            succeeds: Some(old),
            cut,
            ..
        } => std::iter::once(*old).chain(cut.iter().copied()).collect(),
        _ => Vec::new(),
    })
}

/// Lowercase hex.
pub fn hex_encode(b: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push(H[(x >> 4) as usize] as char);
        s.push(H[(x & 15) as usize] as char);
    }
    s
}

/// Decodes lowercase or uppercase hex; invalid input decodes to nothing.
pub fn hex_decode(s: &str) -> Vec<u8> {
    let v = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    };
    let b = s.as_bytes();
    if b.len() % 2 != 0 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(b.len() / 2);
    for p in b.chunks(2) {
        match (v(p[0]), v(p[1])) {
            (Some(h), Some(l)) => out.push(h << 4 | l),
            _ => return Vec::new(),
        }
    }
    out
}

// ------------------------------------------------------------ graph helpers

/// `anc[x]`: the strict ancestors of each entry, within one log.
pub fn ancestry(world: &World, ids: &BTreeSet<Sym>) -> HashMap<Sym, HashSet<Sym>> {
    let mut anc: HashMap<Sym, HashSet<Sym>> = HashMap::new();
    for x in log_order(world, ids) {
        let mut s = HashSet::new();
        for p in &world.entries[&x].parents {
            if let Some(pa) = anc.get(p) {
                s.insert(*p);
                s.extend(pa.iter().copied());
            }
        }
        anc.insert(x, s);
    }
    anc
}

/// Topological order; among ready entries, the smallest id (by symbol
/// text) first.
pub fn log_order(world: &World, ids: &BTreeSet<Sym>) -> Vec<Sym> {
    use std::cmp::Reverse;
    use std::collections::BinaryHeap;
    let mut children: HashMap<Sym, Vec<Sym>> = HashMap::new();
    let mut waiting: HashMap<Sym, usize> = HashMap::new();
    for &x in ids {
        let e = &world.entries[&x];
        let ps: Vec<Sym> = e
            .parents
            .iter()
            .copied()
            .filter(|p| ids.contains(p))
            .collect();
        waiting.insert(x, ps.len());
        for p in ps {
            children.entry(p).or_default().push(x);
        }
    }
    let key = |x: Sym| (world.name(x).to_owned(), x);
    let mut ready: BinaryHeap<Reverse<(String, Sym)>> = waiting
        .iter()
        .filter(|(_, &n)| n == 0)
        .map(|(&x, _)| Reverse(key(x)))
        .collect();
    let mut out = Vec::with_capacity(ids.len());
    while let Some(Reverse((_, x))) = ready.pop() {
        out.push(x);
        for &c in children.get(&x).map(|v| v.as_slice()).unwrap_or(&[]) {
            let w = waiting.get_mut(&c).expect("child");
            *w -= 1;
            if *w == 0 {
                ready.push(Reverse(key(c)));
            }
        }
    }
    out
}

fn s(x: Sym) -> Val {
    Val::Sym(x)
}

fn graph_facts(
    world: &World,
    ids: &BTreeSet<Sym>,
    prefix: &str,
    only_genesis: Option<Sym>,
    f: &mut Facts,
) -> HashMap<Sym, HashSet<Sym>> {
    let anc = ancestry(world, ids);
    let p = |k: &str| format!("{prefix}{k}");
    let (entry, ae, an, genesis, conc) = (p("entry"), p("ae"), p("anc"), p("genesis"), p("conc"));
    for k in [&entry, &ae, &an, &genesis, &conc] {
        f.declare(k);
    }
    let v: Vec<Sym> = ids.iter().copied().collect();
    for &x in &v {
        f.add(&entry, &[s(x)]);
        f.add(&ae, &[s(x), s(x)]);
        // A space has one genesis, the entry whose id is the space's; an
        // identity log's is any entry without parents.
        if only_genesis.map_or(world.entries[&x].parents.is_empty(), |g| g == x) {
            f.add(&genesis, &[s(x)]);
        }
        for &a in &anc[&x] {
            f.add(&an, &[s(a), s(x)]);
            f.add(&ae, &[s(a), s(x)]);
        }
    }
    for (i, &x) in v.iter().enumerate() {
        for &y in &v[i + 1..] {
            if !anc[&y].contains(&x) && !anc[&x].contains(&y) {
                f.add(&conc, &[s(x), s(y)]);
                f.add(&conc, &[s(y), s(x)]);
            }
        }
    }
    anc
}

// ------------------------------------------------------------ identity logs

/// The input facts of the `identity` program for log `ident` over `ids`
/// (`identity_facts`), without `confirm_ok`.
pub fn identity_facts(world: &World, ident: Sym, ids: &BTreeSet<Sym>, algs: Algs) -> Facts {
    let own: BTreeSet<Sym> = ids
        .iter()
        .copied()
        .filter(|x| world.entries[x].log == ident)
        .collect();
    let mut f = Facts::new();
    let anc = graph_facts(world, &own, "", None, &mut f);
    let order = log_order(world, &own);
    f.declare("later");
    for (i, &a) in order.iter().enumerate() {
        for &b in &order[i + 1..] {
            f.add("later", &[s(a), s(b)]);
        }
    }
    for k in [
        "signer",
        "add",
        "readd",
        "rem",
        "selfrep",
        "is_selfrep",
        "badops",
        "policy",
        "change",
        "guardian",
        "threshold",
        "unguarded",
        "majority",
        "bad_policy",
        "ctrl",
        "recover",
        "keeps",
        "bad_decision",
        "sek",
        "unknown",
        "unsigned",
        "confirm_ok",
        "confirm_held",
    ] {
        f.declare(k);
    }
    // keys of an algorithm the device lacks, named by an add_key of this
    // log (D211)
    let mut unknown: HashSet<Sym> = HashSet::new();
    for &x in &own {
        for op in &world.entries[&x].ops {
            if let Op::Add { key, .. } = op {
                if lacks(algs, op) && unknown.insert(*key) {
                    f.add("unknown", &[s(*key)]);
                }
            }
        }
    }
    // keys each entry names: added, or a recovery's new root
    let names_of: HashMap<Sym, HashSet<Sym>> = own
        .iter()
        .map(|&x| {
            let n = world.entries[&x]
                .ops
                .iter()
                .filter_map(|op| match op {
                    Op::Add { key, .. } => Some(*key),
                    Op::Recover { root, .. } => Some(*root),
                    _ => None,
                })
                .collect();
            (x, n)
        })
        .collect();
    for &x in &own {
        let e = &world.entries[&x];
        if unknown.contains(&e.signer) {
            // a signature it cannot check
            f.add("unsigned", &[s(x), s(e.signer)]);
        } else {
            f.add("signer", &[s(x), s(e.signer)]);
        }
        let names: Vec<&str> = e.ops.iter().map(Op::name).collect();
        let named_before: HashSet<Sym> = anc[&x]
            .iter()
            .flat_map(|a| names_of[a].iter().copied())
            .collect();
        // the device cannot check the proof of an earlier add_key of a key
        // of an algorithm it lacks, so it never counts one as named again
        let readd = e.ops.iter().any(|op| {
            matches!(op, Op::Add { key, .. } if named_before.contains(key) && !unknown.contains(key))
        });
        if readd {
            f.add("readd", &[s(x)]);
        }
        for op in &e.ops {
            match op {
                Op::Add { key, power, .. } => f.add("add", &[s(x), s(*key), Val::Int(*power)]),
                Op::Rem { key } => f.add("rem", &[s(x), s(*key)]),
                Op::Policy {
                    changes,
                    guardians,
                    slots,
                    threshold,
                    controller,
                } => {
                    f.add("policy", &[s(x)]);
                    if let Some(p) = changes {
                        f.add("change", &[s(x), s(*p)]);
                    }
                    for g in guardians {
                        f.add("guardian", &[s(x), s(*g)]);
                    }
                    f.add("threshold", &[s(x), Val::Int(*threshold)]);
                    let n = *slots as i64;
                    if n == 0 {
                        f.add("unguarded", &[s(x)]);
                        if changes.is_none() {
                            // genesis: its root controls
                            for o in &e.ops {
                                if let Op::Add { key, power: 3, .. } = o {
                                    f.add("ctrl", &[s(x), s(*key)]);
                                }
                            }
                        } else if let Some(c) = controller {
                            f.add("ctrl", &[s(x), s(*c)]);
                        }
                    } else if n / 2 < *threshold && *threshold <= n {
                        f.add("majority", &[s(x)]);
                    } else {
                        f.add("bad_policy", &[s(x)]);
                    }
                }
                Op::Recover {
                    root,
                    keeps,
                    policy,
                } => {
                    f.add("recover", &[s(x), s(*root), s(*policy)]);
                    for k in keeps {
                        f.add("keeps", &[s(x), s(*k)]);
                    }
                }
                Op::Sek => f.add("sek", &[s(x)]),
                _ => {}
            }
        }
        let decision = names.contains(&"recover") || names.contains(&"policy");
        if decision && !e.parents.is_empty() && e.ops.len() != 1 {
            f.add("bad_decision", &[s(x)]); // a decision is alone in its entry
        }
        if e.ops
            .iter()
            .any(|op| matches!(op, Op::Recover { root, .. } if named_before.contains(root)))
        {
            f.add("bad_decision", &[s(x)]); // a new root is a new key
        }
        // root replacement: exactly add root N and remove the signer
        let mut sorted = names.clone();
        sorted.sort_unstable();
        if (sorted == ["add", "rem"] || sorted == ["add", "protocol", "rem"])
            && !readd
            && e.ops
                .iter()
                .any(|op| matches!(op, Op::Add { power: 3, .. }))
            && e.ops
                .iter()
                .any(|op| matches!(op, Op::Rem { key } if *key == e.signer))
        {
            let n = e
                .ops
                .iter()
                .find_map(|op| match op {
                    Op::Add { key, .. } => Some(*key),
                    _ => None,
                })
                .expect("add");
            f.add("selfrep", &[s(x), s(e.signer), s(n)]);
            f.add("is_selfrep", &[s(x)]);
            continue;
        }
        // decisions are judged only as decisions, never as ordinary
        // entries; whether a removal targets a lower power is decided by
        // the rules
        // add_space_key is alone in its entry (D136)
        let lone = !names.contains(&"spacekey") || names.len() == 1;
        for p in 1..=3 {
            let mut bad = decision
                || readd
                || !lone
                || e.ops.iter().any(|op| {
                    !allowed(p, op.name())
                        && !matches!(op, Op::SpaceKey { key } if *key == e.signer)
                });
            for op in &e.ops {
                if let Op::Add { power, .. } = op {
                    if *power >= 3 || *power > p {
                        bad = true; // roots are added only by replacement
                    }
                }
            }
            if bad {
                f.add("badops", &[s(x), Val::Int(p)]);
            }
        }
    }
    f
}

/// `confirm_ok(G, D)`: a confirmation of D, judged in G's log as of its own
/// causal past; `confirm_held(G, D)`: one the device cannot judge, because
/// it holds G's log unjudged as of the confirmation.
fn confirm_facts(world: &World, ident: Sym, ids: &BTreeSet<Sym>, algs: Algs, f: &mut Facts) {
    let decisions: HashSet<Sym> = ids
        .iter()
        .copied()
        .filter(|x| world.entries[x].log == ident)
        .collect();
    for &c in ids {
        let e = &world.entries[&c];
        if e.log == ident {
            continue;
        }
        for op in &e.ops {
            if let Op::Confirm { decision } = op {
                if decisions.contains(decision) {
                    let past = world.closure([c]);
                    let r = evaluate_identity_with(world, e.log, &past, algs);
                    if r.unjudged || held_for_base(world, e.log, &past, &r) {
                        f.add("confirm_held", &[s(e.log), s(*decision)]);
                    } else if r.is_valid(c) && !r.frozen {
                        f.add("confirm_ok", &[s(e.log), s(*decision)]);
                    }
                }
            }
        }
    }
}

/// Whether a device holds `log` unjudged over `past` for its base, as
/// `held_base` in `log.rs` does a log of its own: a genesis, or an entry
/// valid or in effect there, whose protocol record names a base this
/// software does not know. This software knows one base, so two
/// `set_protocol`s naming different bases always name one it does not
/// know. A confirmation from such a log cannot be judged, and is
/// `confirm_held` as for an algorithm the device lacks (D211): a
/// confirmation counts only where the guardian's log can be judged
/// (`identity.md#guardian-decisions`), and the guarded log is not judged
/// in part (`evolution.md#a-base-a-device-does-not-know`).
fn held_for_base(world: &World, log: Sym, past: &BTreeSet<Sym>, r: &IdentityResult) -> bool {
    past.iter().any(|&x| {
        let e = &world.entries[&x];
        e.log == log
            && world.unknown_base.contains(&x)
            && (e.parents.is_empty() || r.is_valid(x) || r.has("in_effect", &[Val::Sym(x)]))
    })
}

/// The relations an identity evaluation reports.
pub const IDENTITY_RESULTS: [&str; 19] = [
    "valid",
    "in_effect",
    "applied",
    "tainted",
    "effective",
    "effective_at",
    "removed",
    "removed_at",
    "removal",
    "root_eff",
    "current_policy",
    "current_key",
    "rec_removes",
    "key_added",
    "votes",
    "suspended",
    "kpow",
    "cut",
    "past_cut",
];

/// The result of evaluating an identity log.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IdentityResult {
    /// Each relation of [`IDENTITY_RESULTS`].
    pub rels: BTreeMap<&'static str, HashSet<Box<[Val]>>>,
    /// Whether the identity is frozen.
    pub frozen: bool,
    /// Whether the identity is contested.
    pub contested: bool,
    /// Whether the device holds the log unjudged, relying on none of the
    /// rest: a key of an algorithm it lacks could change the result (D211).
    pub unjudged: bool,
}

impl IdentityResult {
    /// The tuples of a reported relation.
    pub fn rel(&self, name: &str) -> impl Iterator<Item = &[Val]> {
        self.rels.get(name).into_iter().flatten().map(|t| &t[..])
    }

    /// Whether `name(tuple)` holds.
    pub fn has(&self, name: &str, tuple: &[Val]) -> bool {
        self.rels.get(name).is_some_and(|r| r.contains(tuple))
    }

    /// Whether entry `x` is valid.
    pub fn is_valid(&self, x: Sym) -> bool {
        self.has("valid", &[Val::Sym(x)])
    }

    /// The symbols of a unary relation.
    pub fn unary(&self, name: &str) -> BTreeSet<Sym> {
        self.rel(name)
            .filter_map(|t| match t {
                [Val::Sym(x)] => Some(*x),
                _ => None,
            })
            .collect()
    }
}

/// Evaluates identity `ident` over the causally closed set `ids`
/// (`evaluate_identity`), as a device that has every algorithm.
///
/// # Panics
///
/// If an evaluation recurs, which hash links make impossible.
pub fn evaluate_identity(world: &World, ident: Sym, ids: &BTreeSet<Sym>) -> Rc<IdentityResult> {
    evaluate_identity_with(world, ident, ids, None)
}

/// Evaluates identity `ident` over the causally closed set `ids` as a
/// device whose software has the algorithms `algs` (`evaluate_identity`
/// with `algs`). With [`IdentityResult::unjudged`] the device holds the log
/// and relies on none of the rest of the result.
///
/// # Panics
///
/// If an evaluation recurs, which hash links make impossible.
pub fn evaluate_identity_with(
    world: &World,
    ident: Sym,
    ids: &BTreeSet<Sym>,
    algs: Algs,
) -> Rc<IdentityResult> {
    let ids: BTreeSet<Sym> = ids
        .iter()
        .copied()
        .filter(|x| world.entries.contains_key(x))
        .collect();
    let key: CacheKey = (
        ident,
        ids.iter().copied().collect(),
        algs.map(|a| a.iter().copied().collect()),
    );
    if let Some(r) = world.cache.borrow().get(&key) {
        return r.clone();
    }
    assert!(
        !world.active.borrow().contains(&key),
        "identity evaluation of {} recurs",
        world.name(ident)
    );
    world.active.borrow_mut().push(key.clone());
    let mut f = identity_facts(world, ident, &ids, algs);
    confirm_facts(world, ident, &ids, algs, &mut f);
    world.active.borrow_mut().pop();
    let rel = evaluate(identity_program(), &f, &world.symbols);
    let r = Rc::new(IdentityResult {
        rels: IDENTITY_RESULTS.iter().map(|&k| (k, rel.set(k))).collect(),
        frozen: rel.any("frozen"),
        contested: rel.any("contested"),
        unjudged: rel.any("unjudged"),
    });
    world.cache.borrow_mut().insert(key, r.clone());
    r
}

// ------------------------------------------------------------------ spaces

/// What a genesis says of its space (`genesis_shape`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenesisShape {
    /// The owner it names, if it names exactly its own author as one.
    pub owner: Option<Sym>,
    /// The identities it names, sorted by symbol text, each once.
    pub named: Vec<Sym>,
    /// Whether it is formed as `spaces.md#members-and-roles` requires.
    pub ok: bool,
}

/// The shape of the genesis `e` (`genesis_shape`).
pub fn genesis_shape(world: &World, e: &Entry) -> GenesisShape {
    let author = e.author.unwrap_or(world.none);
    let named: Vec<(Sym, i64)> = e
        .ops
        .iter()
        .filter_map(|op| match op {
            Op::AddMember { member, role } => Some((*member, *role)),
            _ => None,
        })
        .collect();
    let owners: BTreeSet<Sym> = named
        .iter()
        .filter(|(_, r)| *r == 3)
        .map(|(m, _)| *m)
        .collect();
    let owner = (owners.len() == 1 && owners.contains(&author)).then_some(author);
    let mine: Vec<i64> = named
        .iter()
        .filter(|(m, _)| *m == author)
        .map(|(_, r)| *r)
        .collect();
    let starts: Vec<&Op> = e
        .ops
        .iter()
        .filter(|op| matches!(op, Op::Start { .. }))
        .collect();
    // a successor's genesis names the old space and its cut together, and
    // the cut is entries of the old space (fields 3, 4, 6 and 8 all or none)
    let cut_ok = starts.iter().all(|op| match op {
        Op::Start {
            succeeds,
            cut,
            formed,
        } => {
            *formed
                && succeeds.is_none_or(|old| {
                    cut.iter()
                        .all(|c| world.entries.get(c).is_some_and(|ce| ce.log == old))
                })
        }
        _ => true,
    });
    let suites = e
        .ops
        .iter()
        .filter(|op| matches!(op, Op::Suite { .. }))
        .count();
    let ok = starts.len() == 1
        && cut_ok
        && suites == 1
        && !mine.is_empty()
        && owners.iter().all(|m| *m == author)
        && named.iter().filter(|(_, r)| *r == 3).count() <= 1
        && named.iter().all(|(_, r)| (0..=3).contains(r))
        && (owner.is_some() || named.iter().all(|(_, r)| *r < 2))
        && {
            // besides `start`, `suite` and `add_member`, only what the
            // highest role it gives its author may perform; never a `succeed`
            let top = mine.iter().copied().max().expect("its author is named");
            e.ops.iter().all(|op| {
                matches!(
                    op,
                    Op::Start { .. } | Op::AddMember { .. } | Op::Suite { .. }
                ) || (!matches!(op, Op::Succeed { .. }) && role_allows(top, op.name()))
            })
        };
    let mut first: Vec<Sym> = named.iter().map(|(m, _)| *m).collect();
    first.sort_by(|a, b| world.name(*a).cmp(world.name(*b)));
    first.dedup();
    GenesisShape {
        owner,
        named: first,
        ok,
    }
}

/// The space suite a genesis names (`genesis_suite`), if it names one.
pub fn genesis_suite(e: &Entry) -> Option<Sym> {
    e.ops.iter().find_map(|op| match op {
        Op::Suite { suite } => Some(*suite),
        _ => None,
    })
}

/// The space a genesis succeeds, and its cut (`genesis_old`).
pub fn genesis_old(e: &Entry) -> Option<(Sym, &[Sym])> {
    e.ops.iter().find_map(|op| match op {
        Op::Start {
            succeeds: Some(old),
            cut,
            ..
        } => Some((*old, cut.as_slice())),
        _ => None,
    })
}

/// The input facts of the `space` program (`space_facts`), without the
/// facts from identity logs and from other spaces.
pub fn space_facts(world: &World, space: Sym, ids: &BTreeSet<Sym>) -> (Facts, BTreeSet<Sym>) {
    let own: BTreeSet<Sym> = ids
        .iter()
        .copied()
        .filter(|x| world.entries[x].log == space)
        .collect();
    let mut f = Facts::new();
    graph_facts(world, &own, "s_", Some(space), &mut f);
    for k in [
        "author",
        "skey",
        "cites",
        "adds",
        "s_names",
        "s_keep",
        "s_keep_alone",
        "s_handon",
        "s_badops",
        "s_badgenesis",
        "decider",
        "s_suite",
    ] {
        f.declare(k);
    }
    if own.contains(&space) {
        let shape = genesis_shape(world, &world.entries[&space]);
        if let Some(q) = genesis_suite(&world.entries[&space]) {
            f.add("s_suite", &[s(q)]);
        }
        // only the owner names a successor: a space with no owner never
        // ends (D106)
        if let Some(o) = shape.owner {
            f.add("decider", &[s(o)]);
        }
        if !shape.ok {
            f.add("s_badgenesis", &[s(space)]);
        }
    }
    for &x in &own {
        let e = &world.entries[&x];
        f.add("author", &[s(x), s(e.author.unwrap_or(world.none))]);
        f.add("skey", &[s(x), s(e.signer)]);
        f.add("cites", &[s(x), s(e.head.unwrap_or(world.none))]);
        for op in &e.ops {
            match op {
                Op::AddMember { member, role } => {
                    f.add("adds", &[s(x), s(*member), Val::Int(*role)])
                }
                // a hand-on says so itself (field 5)
                Op::Succeed {
                    successor,
                    new_owner,
                } => {
                    f.add("s_names", &[s(x), s(*successor)]);
                    if new_owner.is_some() {
                        f.add("s_handon", &[s(x)]);
                    }
                }
                Op::Keep {
                    key,
                    entries,
                    alone,
                } => {
                    let fact = if *alone { "s_keep_alone" } else { "s_keep" };
                    for t in entries {
                        f.add(fact, &[s(x), s(*key), s(*t)]);
                    }
                }
                _ => {}
            }
        }
        if e.parents.is_empty() {
            continue; // a genesis is judged by its shape
        }
        for r in 0..=3 {
            let mut bad = false;
            for op in &e.ops {
                match op {
                    // includes a start outside a genesis, and a succeed by
                    // anyone but the owner
                    _ if !role_allows(r, op.name()) => bad = true,
                    // only a genesis names an owner
                    Op::AddMember { role, .. } if !(0..=2).contains(role) => bad = true,
                    _ => {}
                }
            }
            if bad {
                f.add("s_badops", &[s(x), Val::Int(r)]);
            }
        }
    }
    (f, own)
}

/// The relations a space evaluation reports.
pub const SPACE_RESULTS: [&str; 11] = [
    "valid",
    "member",
    "author_ok",
    "named",
    "closed",
    "candidate",
    "successor",
    "root",
    "move",
    "ordinary",
    "leads_to",
];

/// The result of evaluating a space.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SpaceResult {
    /// Each relation of [`SPACE_RESULTS`].
    pub rels: BTreeMap<&'static str, HashSet<Box<[Val]>>>,
    /// `leads`: a suite move descends from this space, by successions a
    /// device follows on its own.
    pub leads: bool,
}

/// What a verifier knows of space suites (`REPLACES` and `KNOWN` in
/// `world.py`), by name, and whether the rules of suite moves apply.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Suites {
    /// For each suite, the suites its document lists as replaced.
    pub replaces: Vec<(String, Vec<String>)>,
    /// The suites the verifier's software has.
    pub known: BTreeSet<String>,
    /// With `false`, nothing is learned of the spaces that succeed this
    /// one, and the rules are exactly those before M1-M4 (`moves`).
    pub moves: bool,
}

impl Suites {
    /// The model's: suites 1, 2 and 3 known, each replacing those before
    /// it, and a forger's document X, which no software has, listing 1.
    pub fn model() -> Suites {
        let v = |x: &[&str]| x.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        Suites {
            replaces: vec![
                ("1".into(), v(&[])),
                ("2".into(), v(&["1"])),
                ("3".into(), v(&["1", "2"])),
                ("X".into(), v(&["1"])),
            ],
            known: ["1", "2", "3"].iter().map(|s| s.to_string()).collect(),
            moves: true,
        }
    }
}

impl SpaceResult {
    /// The tuples of a reported relation.
    pub fn rel(&self, name: &str) -> impl Iterator<Item = &[Val]> {
        self.rels.get(name).into_iter().flatten().map(|t| &t[..])
    }

    /// The symbols of a unary relation.
    pub fn unary(&self, name: &str) -> BTreeSet<Sym> {
        self.rel(name)
            .filter_map(|t| match t {
                [Val::Sym(x)] => Some(*x),
                _ => None,
            })
            .collect()
    }
}

/// Evaluates space `space` over the closure of `ids` (`evaluate_space`),
/// with the model's suites ([`Suites::model`]).
pub fn evaluate_space(world: &World, space: Sym, ids: &BTreeSet<Sym>) -> SpaceResult {
    evaluate_space_with(world, space, ids, &Suites::model())
}

/// Evaluates space `space` over the closure of `ids`, as a device whose
/// software knows `suites` (`evaluate_space`).
///
/// Whether an author is contested or frozen enters only through the cut
/// (D146): `id_past_cut`. The spaces whose genesis names this one are
/// evaluated over all their entries in `world`, to learn whether each is a
/// suite move and whether a move descends from it (D190); each names the
/// one before it by a hash, so the recursion ends.
///
/// # Panics
///
/// If an evaluation recurs, which hash links make impossible.
pub fn evaluate_space_with(
    world: &World,
    space: Sym,
    ids: &BTreeSet<Sym>,
    suites: &Suites,
) -> SpaceResult {
    let ids = world.closure(ids.iter().copied());
    let (mut f, own) = space_facts(world, space, &ids);
    for k in ["replaces", "known", "succ_genesis", "succ_owner", "s_leads"] {
        f.declare(k);
    }
    for (q2, qs) in &suites.replaces {
        let Some(q2) = world.get_sym(q2) else {
            continue;
        };
        for q1 in qs {
            if let Some(q1) = world.get_sym(q1) {
                f.add("replaces", &[s(q2), s(q1)]);
            }
        }
    }
    for q in &suites.known {
        if let Some(q) = world.get_sym(q) {
            f.add("known", &[s(q)]);
        }
    }
    if suites.moves {
        let key: CacheKey = (space, vec![u32::MAX], None);
        assert!(
            !world.active.borrow().contains(&key),
            "space evaluation of {} recurs",
            world.name(space)
        );
        world.active.borrow_mut().push(key);
        let mut later: Vec<Sym> = world
            .order
            .iter()
            .copied()
            .filter(|t| {
                let e = &world.entries[t];
                e.log == *t && genesis_old(e).is_some_and(|(old, _)| old == space)
            })
            .collect();
        later.sort_by(|a, b| world.name(*a).cmp(world.name(*b)));
        for t in later {
            let e = &world.entries[&t];
            let rt = evaluate_space_with(world, t, &world.log_ids(t), suites);
            if rt.unary("root").contains(&t) {
                if let Some(q) = genesis_suite(e) {
                    f.add(
                        "succ_genesis",
                        &[s(t), s(e.author.unwrap_or(world.none)), s(q)],
                    );
                }
                if let Some(o) = genesis_shape(world, e).owner {
                    f.add("succ_owner", &[s(t), s(o)]);
                }
            }
            if rt.leads {
                f.add("s_leads", &[s(t)]);
            }
        }
        world.active.borrow_mut().pop();
    }
    let authors: BTreeSet<Sym> = own
        .iter()
        .map(|x| world.entries[x].author.unwrap_or(world.none))
        .collect();
    for k in [
        "id_effective_at",
        "id_removed",
        "id_removed_at",
        "id_past_cut",
    ] {
        f.declare(k);
    }
    let everything = world.all();
    for &a in &authors {
        // the verifier's identity logs: everything it holds about the
        // author, including guardians' confirmations
        let r = evaluate_identity(world, a, &everything);
        for t in r.rel("effective_at") {
            f.add("id_effective_at", &[s(a), t[0], t[1]]);
        }
        for t in r.rel("removed") {
            f.add("id_removed", &[s(a), t[0]]);
        }
        for t in r.rel("removed_at") {
            f.add("id_removed_at", &[s(a), t[0], t[1]]);
        }
        for t in r.rel("past_cut") {
            f.add("id_past_cut", &[s(a), t[0]]);
        }
    }
    let rel = evaluate(space_program(), &f, &world.symbols);
    SpaceResult {
        rels: SPACE_RESULTS.iter().map(|&k| (k, rel.set(k))).collect(),
        leads: rel.any("leads"),
    }
}
