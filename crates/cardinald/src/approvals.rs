//! What the person lets each program have (`apps.md#approvals`, D366):
//! the approval nodes of the account (kind 18), what they come to for one
//! program on one device, and the ops that change them. An approval is for
//! an application, all of the person's spaces of it now and later or only
//! those chosen (fields 8 and 9), or for one space (field 4): one chosen,
//! one the program started, or one approved before D366.
//!
//! And what this device alone keeps of asking ([`Asked`]): how often the
//! person said no to a program for an application, so that they are not
//! asked a third time, and the numbers questions were given.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Mutex;

use cardinal_encoding::{Record, Value};
use cardinal_space::{account, NodeId, NodeKind, Profile, SpaceId, SpaceOp, ROOT};

use crate::apps::{taken, APPROVAL};
use crate::core::Core;

/// What an approval covers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Covers {
    /// Field 4: the id of one space (D105). One made before that named an
    /// application there, which is no space's id, and so covers nothing.
    Space(SpaceId),
    /// Field 8: an application, by its document's hash.
    Application {
        root: [u8; 32],
        /// Field 9: only the spaces chosen, each by an approval of its own.
        chosen: bool,
        /// Field 10: the application's title, as its document said it.
        title: String,
    },
}

/// An approval node of the account.
#[derive(Clone, Debug)]
pub struct Approval {
    pub node: NodeId,
    pub device: [u8; 32],
    pub program: String,
    pub named: String,
    pub covers: Covers,
    pub change: bool,
    pub revoked: bool,
}

/// Every approval the account holds. A node with both field 4 and field 8,
/// or neither, or one of them that is not 32 bytes, is malformed and is
/// none.
pub fn approvals(core: &Core) -> Vec<Approval> {
    let Some(acc) = core.account().and_then(|a| a.space.as_ref()) else {
        return Vec::new();
    };
    approvals_in(acc.state())
}

pub fn approvals_in(st: &cardinal_space::State) -> Vec<Approval> {
    st.children(&ROOT)
        .into_iter()
        .filter(|n| n.kind == NodeKind::Uint(APPROVAL) && !n.deleted)
        .filter_map(read)
        .collect()
}

fn read(n: &cardinal_space::Node) -> Option<Approval> {
    let values = |k| n.values(k).iter().filter_map(|v| v.value.as_ref());
    let last = |k| values(k).next_back();
    let b32 = |k| -> Option<[u8; 32]> { last(k)?.as_bytes()?.try_into().ok() };
    let text = |k| last(k).and_then(Value::as_text).map(str::to_owned);
    let yes = |v: &Value| v.as_bool() == Some(true);
    let (space, application) = (last(4).is_some(), last(8).is_some());
    // of values two devices set apart, the narrower is read: chosen where
    // any says so, revoked where any says so, to change only where all do
    let (covers, change) = match (space, application) {
        (true, false) => (Covers::Space(b32(4)?), last(5).is_some_and(yes)),
        (false, true) => {
            let covers = Covers::Application {
                root: b32(8)?,
                chosen: values(9).any(|v| v.as_bool() != Some(false)),
                title: text(10).unwrap_or_default(),
            };
            (covers, last(5).is_some() && values(5).all(yes))
        }
        _ => return None,
    };
    Some(Approval {
        node: n.id,
        device: b32(1)?,
        program: text(2)?,
        named: text(3).unwrap_or_default(),
        covers,
        change,
        revoked: values(6).any(yes),
    })
}

/// What the person said of one application to one program on one device:
/// its approvals of field 8, read as one where there is more than one, the
/// narrowest of them.
#[derive(Clone, Debug, Default)]
pub struct Standing {
    pub nodes: Vec<NodeId>,
    /// Any is revoked: the program has nothing of the application, not
    /// what its approvals for single spaces cover either.
    pub off: bool,
    pub chosen: bool,
    pub change: bool,
    pub title: String,
}

/// Each application the person said something of to `program` on `device`,
/// by its document's hash.
pub fn standings(
    all: &[Approval],
    device: &[u8; 32],
    program: &str,
) -> HashMap<[u8; 32], Standing> {
    let mut out: HashMap<[u8; 32], Standing> = HashMap::new();
    for a in all {
        let Covers::Application {
            root,
            chosen,
            title,
        } = &a.covers
        else {
            continue;
        };
        if a.device != *device || a.program != program {
            continue;
        }
        let s = out.entry(*root).or_insert_with(|| Standing {
            change: true,
            ..Default::default()
        });
        s.nodes.push(a.node);
        s.off |= a.revoked;
        s.chosen |= chosen;
        s.change &= a.change;
        if s.title.is_empty() {
            s.title.clone_from(title);
        }
    }
    out
}

/// The application a space held here is of.
pub fn application_of(core: &Core, space: &SpaceId) -> Option<[u8; 32]> {
    let sp = core.spaces.get(space)?.space.as_ref()?;
    match sp.profile() {
        Profile::Named(root) => Some(root),
        _ => None,
    }
}

/// The spaces `program` has on `device`, and whether it may change each:
/// every space the person joined of an application it has all of; those
/// its approvals for one space cover, unless their application is turned
/// off for it; and those the person took from an offer (D320) of an
/// application it has a yes for, but one the person took away from this
/// program. What is recorded for a space holds for its successor
/// (`profiles.md#account`, "A successor takes its place"), so each is
/// given as the space that stands now.
///
/// `as_if_on` reads that application as if it were not turned off: what
/// the program would have again.
pub fn spaces_given(
    core: &Core,
    all: &[Approval],
    device: &[u8; 32],
    program: &str,
    as_if_on: Option<&[u8; 32]>,
) -> HashMap<SpaceId, bool> {
    let mut stand = standings(all, device, program);
    if let Some(s) = as_if_on.and_then(|root| stand.get_mut(root)) {
        s.off = false;
    }
    let mut out: HashMap<SpaceId, bool> = HashMap::new();
    let mut taken_away: HashSet<SpaceId> = HashSet::new();
    // the applications it has a yes for, and whether that is to change
    let mut yes: HashMap<[u8; 32], bool> = HashMap::new();
    for a in all {
        let Covers::Space(space) = &a.covers else {
            continue;
        };
        if a.device != *device || a.program != program {
            continue;
        }
        let now = core.current(space);
        let root = application_of(core, &now);
        if root.is_some_and(|r| stand.get(&r).is_some_and(|s| s.off)) {
            continue;
        }
        if a.revoked {
            taken_away.insert(now);
            continue;
        }
        *out.entry(now).or_default() |= a.change;
        if let Some(root) = root {
            *yes.entry(root).or_default() |= a.change;
        }
    }
    for (root, s) in stand.iter().filter(|(_, s)| !s.off) {
        yes.insert(*root, s.change);
        if s.chosen {
            continue;
        }
        for id in core.spaces.keys() {
            if application_of(core, id) == Some(*root)
                && core.is_joined(id)
                && !core.is_superseded(id)
            {
                *out.entry(*id).or_default() |= s.change;
            }
        }
    }
    for t in taken(core).into_iter().filter(|t| !t.revoked) {
        let now = core.current(&t.space);
        let Some(change) = yes.get(&t.application) else {
            continue;
        };
        if out.contains_key(&now) || !taken_away.contains(&now) {
            *out.entry(now).or_default() |= *change;
        }
    }
    out
}

/// The spaces that `space`, which `program` has on `device`, came in place
/// of, the nearest first: those it had before they were succeeded, so that
/// what it keeps by their handles can go on (`apps.md`, `spaces`). One it
/// cannot be shown to have had is left out: a program is not told that a
/// space it is given now had another before it which it was not given.
///
/// The account says which space came in place of which, and when this
/// person's devices followed. An approval from before then, of that space
/// or of one before it, or a yes for all of the application's that has not
/// been narrowed or turned off and on again since, is what shows it.
pub fn given_before(
    core: &Core,
    all: &[Approval],
    device: &[u8; 32],
    program: &str,
    space: &SpaceId,
) -> Vec<SpaceId> {
    let Some(acc) = core.account().and_then(|a| a.space.as_ref()) else {
        return Vec::new();
    };
    let st = acc.state();
    let chain = account::succeeded_chain(st, space);
    if chain.len() == 1 {
        return Vec::new();
    }
    let entry_time = |v: &cardinal_space::state::FieldValue| acc.dag().get(&v.entry)?.time();
    // when the account was told that `new` came in place of another
    let followed = |new: &SpaceId| -> Option<u64> {
        let records = account::spaces(st).into_iter().filter(|r| r.space == *new);
        let nodes = records.filter_map(|r| st.node(&r.node));
        let times = nodes.filter_map(|n| {
            let set = n.values(account::SUCCEEDED).iter();
            set.filter_map(entry_time).min().or(n.created)
        });
        times.min()
    };
    // since when an approval has stood as it does now
    let stands_since = |a: &Approval| -> Option<u64> {
        let n = st.node(&a.node)?;
        let later = [6, 9].into_iter().flat_map(|k| n.values(k));
        let later = later.filter(|v| v.entry != n.created_in);
        later
            .map(entry_time)
            .try_fold(n.created?, |t, l| Some(t.max(l?)))
    };
    let mine: Vec<&Approval> = all
        .iter()
        .filter(|a| a.device == *device && a.program == program && !a.revoked)
        .collect();
    let root = application_of(core, space);
    let of_it = |a: &Approval| match &a.covers {
        Covers::Space(s) => application_of(core, &core.current(s)) == root,
        Covers::Application { root: r, .. } => Some(*r) == root,
    };
    let taken: Vec<SpaceId> = taken(core)
        .into_iter()
        .filter(|t| !t.revoked)
        .map(|t| t.space)
        .collect();
    (1..chain.len())
        .filter(|i| {
            let and_before = &chain[*i..];
            let Some(followed) = followed(&chain[i - 1]) else {
                return false;
            };
            let before = |a: &Approval| stands_since(a).is_some_and(|t| t < followed);
            mine.iter().any(|a| match &a.covers {
                Covers::Space(s) if and_before.contains(s) => true,
                Covers::Application { chosen: false, .. } if of_it(a) => before(a),
                _ => and_before.iter().any(|s| taken.contains(s)) && of_it(a) && before(a),
            })
        })
        .map(|i| chain[i])
        .collect()
}

// ---- What is written ----

/// The `create` of an approval for one space: `device`, the device it is
/// for, approves `program`, which says it is `named`, for `space`, and
/// whether it may `change` it. Field 7 is not in base 1 (D307), and none
/// is written.
pub fn approval_op(
    device: &[u8; 32],
    program: &str,
    named: &str,
    space: &SpaceId,
    change: bool,
) -> SpaceOp {
    SpaceOp::create(
        NodeKind::Uint(APPROVAL),
        ROOT,
        "approval",
        fields(device, program, named)
            .with(4, *space)
            .with(5, change),
    )
}

/// The `create` of an approval for an application (D366): all of the
/// person's spaces of it, now and later, or only those `chosen`.
#[allow(clippy::too_many_arguments)]
pub fn application_op(
    device: &[u8; 32],
    program: &str,
    named: &str,
    root: &[u8; 32],
    title: &str,
    change: bool,
    chosen: bool,
) -> SpaceOp {
    SpaceOp::create(
        NodeKind::Uint(APPROVAL),
        ROOT,
        "approval",
        fields(device, program, named)
            .with(5, change)
            .with(8, *root)
            .with_opt(9, chosen.then_some(true))
            .with(10, title),
    )
}

fn fields(device: &[u8; 32], program: &str, named: &str) -> Record {
    Record::new()
        .with(1, *device)
        .with(2, program)
        .with(3, named)
}

/// Which spaces of an application a program is let have.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Which {
    /// All of them, now and later.
    All,
    /// These, and no other of those the person was shown.
    These(HashSet<SpaceId>),
    /// Only those chosen, and those are as they are.
    Chosen,
    /// As it was.
    AsItWas,
}

/// A yes for one application, to one program on one device.
#[derive(Clone, Debug)]
pub struct Yes<'a> {
    pub device: &'a [u8; 32],
    pub program: &'a str,
    pub named: &'a str,
    pub root: [u8; 32],
    pub title: &'a str,
    /// It may change what it is given; where false, whether it may stays
    /// as it is.
    pub change: bool,
    pub which: Which,
    /// The spaces of the application the person was shown to choose from.
    pub shown: &'a [SpaceId],
}

fn set(node: NodeId, key: u64, value: bool) -> SpaceOp {
    SpaceOp::set(node, key, Some(Value::from(value)))
}

/// What writes a yes: the approval for the application, made or set, and
/// of those chosen the approvals for each. Nothing where all is so
/// already.
pub fn yes_ops(core: &Core, y: &Yes) -> Vec<SpaceOp> {
    let all = approvals(core);
    let had = standings(&all, y.device, y.program).remove(&y.root);
    let mut ops = Vec::new();
    let chosen = match (&y.which, &had) {
        (Which::All, _) => false,
        (Which::AsItWas, Some(s)) => s.chosen,
        _ => true,
    };
    let change = y.change || had.as_ref().is_some_and(|s| s.change);
    match &had {
        None => ops.push(application_op(
            y.device, y.program, y.named, &y.root, y.title, change, chosen,
        )),
        Some(s) => {
            for node in &s.nodes {
                if s.off {
                    ops.push(set(*node, 6, false));
                }
                if s.chosen != chosen {
                    ops.push(set(*node, 9, chosen));
                }
                if s.change != change {
                    ops.push(set(*node, 5, change));
                }
            }
        }
    }
    let Which::These(these) = &y.which else {
        // what it has one by one it may now change too
        if change && had.is_some_and(|s| !s.change) {
            for a in all.iter().filter(|a| !a.revoked && !a.change) {
                let Covers::Space(s) = &a.covers else {
                    continue;
                };
                if a.device == *y.device
                    && a.program == y.program
                    && application_of(core, &core.current(s)) == Some(y.root)
                {
                    ops.push(set(a.node, 5, true));
                }
            }
        }
        return ops;
    };
    let taken: HashSet<SpaceId> = taken(core)
        .into_iter()
        .filter(|t| !t.revoked)
        .map(|t| core.current(&t.space))
        .collect();
    for space in y.shown {
        let its: Vec<&Approval> = all
            .iter()
            .filter(|a| a.device == *y.device && a.program == y.program)
            .filter(|a| matches!(&a.covers, Covers::Space(s) if core.current(s) == *space))
            .collect();
        let standing = its.iter().find(|a| !a.revoked);
        if these.contains(space) {
            match standing.or(its.first()) {
                None => ops.push(approval_op(y.device, y.program, y.named, space, change)),
                Some(a) => {
                    if a.revoked {
                        ops.push(set(a.node, 6, false));
                    }
                    if change && !a.change {
                        ops.push(set(a.node, 5, true));
                    }
                }
            }
        } else if its.is_empty() && taken.contains(space) {
            // taken from an offer, and so given without an approval of
            // its own: one that is revoked takes it from this program
            let op = SpaceOp::create(
                NodeKind::Uint(APPROVAL),
                ROOT,
                "approval",
                fields(y.device, y.program, y.named)
                    .with(4, *space)
                    .with(5, change)
                    .with(6, true),
            );
            ops.push(op);
        } else {
            let on = its.iter().filter(|a| !a.revoked);
            ops.extend(on.map(|a| set(a.node, 6, true)));
        }
    }
    ops
}

/// What a space accepted from an offer undoes: the approvals revoked for
/// it, or for one it succeeds, on every device, which would keep it from
/// their programs. Accepting is the person's newer choice.
pub fn accepted_ops(core: &Core, space: &SpaceId) -> Vec<SpaceOp> {
    approvals(core)
        .into_iter()
        .filter(|a| a.revoked)
        .filter(|a| matches!(&a.covers, Covers::Space(s) if core.current(s) == *space))
        .map(|a| SpaceOp::delete(a.node))
        .collect()
}

// ---- What this device keeps of asking ----

/// How many times the person says no before the service asks no more.
pub const MOST_NOS: u32 = 2;

/// The most noes kept: the oldest go first.
const MOST_REFUSED: usize = 500;

/// How many numbers of questions are set aside at a time, so that the
/// file is not written for each.
const NUMBERS: u64 = 100;

/// The person's no to a program for an application, on this device.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Refused {
    pub program: String,
    pub named: String,
    /// The application, by its document's hash.
    pub application: [u8; 32],
    pub title: String,
    /// Whether it asked to change what it was given.
    pub change: bool,
    /// How many times, since the person last said yes.
    pub times: u32,
}

impl Refused {
    /// What `approvals` names it by: made of the program and the
    /// application, since no node holds it.
    pub fn id(&self) -> [u8; 16] {
        let mut h = blake3::Hasher::new_derive_key("cardinal asked no more 1");
        h.update(&self.application);
        h.update(self.program.as_bytes());
        h.finalize().as_bytes()[..16].try_into().expect("16")
    }
}

#[derive(Default, serde::Serialize, serde::Deserialize)]
struct Kept {
    /// The number a question is given after the next start: above every
    /// one given before, so that an answer to a question from before a
    /// restart answers no other.
    #[serde(default)]
    next: u64,
    #[serde(default)]
    refused: Vec<Refused>,
}

/// What this device keeps of asking, in `asked.json`.
pub struct Asked {
    file: Option<PathBuf>,
    /// The next question's number, and what is in the file.
    kept: Mutex<(u64, Kept)>,
}

impl Asked {
    /// As `file` has it; with none, in memory alone.
    pub fn new(file: Option<PathBuf>) -> Asked {
        let kept: Kept = file
            .as_ref()
            .and_then(|f| std::fs::read(f).ok())
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        let next = kept.next.max(1);
        Asked {
            file,
            kept: Mutex::new((next, kept)),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, (u64, Kept)> {
        self.kept.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn save(&self, kept: &Kept) {
        let Some(file) = &self.file else { return };
        let Ok(b) = serde_json::to_vec_pretty(kept) else {
            return;
        };
        if let Err(e) = crate::paths::write_private(file, &b, 0o600) {
            tracing::warn!("keeping what programs were refused: {e:#}");
        }
    }

    /// A number no question had.
    pub fn next(&self) -> u64 {
        let mut k = self.lock();
        let n = k.0;
        k.0 += 1;
        if k.0 > k.1.next {
            k.1.next = n + NUMBERS;
            self.save(&k.1);
        }
        n
    }

    /// How many times the person said no to `program` for `application`
    /// since they last said yes.
    pub fn times(&self, program: &str, application: &[u8; 32]) -> u32 {
        let k = self.lock();
        let r = k.1.refused.iter();
        r.filter(|r| r.program == program && r.application == *application)
            .map(|r| r.times)
            .max()
            .unwrap_or(0)
    }

    /// The person said no.
    pub fn no(&self, program: &str, named: &str, of: &[([u8; 32], String)], change: bool) {
        let mut k = self.lock();
        let refused = &mut k.1.refused;
        for (application, title) in of {
            let at = refused
                .iter()
                .position(|r| r.program == program && r.application == *application);
            let times = at.map_or(0, |i| refused.remove(i).times);
            refused.push(Refused {
                program: program.to_owned(),
                named: named.to_owned(),
                application: *application,
                title: title.clone(),
                change,
                times: times.saturating_add(1),
            });
        }
        let over = refused.len().saturating_sub(MOST_REFUSED);
        refused.drain(..over);
        self.save(&k.1);
    }

    /// The person said yes, or no longer means the no.
    pub fn yes(&self, program: &str, of: &[[u8; 32]]) {
        let mut k = self.lock();
        let before = k.1.refused.len();
        let gone = |r: &Refused| r.program == program && of.contains(&r.application);
        k.1.refused.retain(|r| !gone(r));
        if k.1.refused.len() != before {
            self.save(&k.1);
        }
    }

    /// What programs are asked for no more: the noes said twice.
    pub fn no_more(&self) -> Vec<Refused> {
        let k = self.lock();
        let r = k.1.refused.iter();
        r.filter(|r| r.times >= MOST_NOS).cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_question_s_number_is_never_given_again() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("asked.json");
        let a = Asked::new(Some(file.clone()));
        let given: Vec<u64> = (0..NUMBERS + 5).map(|_| a.next()).collect();
        assert_eq!(given[..3], [1, 2, 3]);
        assert!(given.windows(2).all(|w| w[1] == w[0] + 1));
        let b = Asked::new(Some(file));
        assert!(b.next() > *given.last().unwrap());
    }

    #[test]
    fn a_second_no_is_kept_and_a_yes_forgets_both() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("asked.json");
        let (lists, chores) = ([1; 32], [2; 32]);
        let of = [(lists, "Lists".to_owned()), (chores, "Chores".to_owned())];
        let a = Asked::new(Some(file.clone()));
        a.no("/bin/l", "Lists", &of, true);
        assert!(a.no_more().is_empty());
        let a = Asked::new(Some(file.clone()));
        a.no("/bin/l", "Lists", &of[..1], true);
        // another program's no is its own
        a.no("/bin/m", "Meals", &of, false);
        let a = Asked::new(Some(file));
        assert_eq!(a.times("/bin/l", &lists), 2);
        assert_eq!(a.times("/bin/l", &chores), 1);
        assert_eq!(a.times("/bin/m", &lists), 1);
        let no_more = a.no_more();
        assert_eq!(no_more.len(), 1);
        assert_eq!(
            (no_more[0].title.as_str(), no_more[0].application),
            ("Lists", lists)
        );
        a.yes("/bin/l", &[lists]);
        assert!(a.no_more().is_empty());
        assert_eq!(a.times("/bin/l", &chores), 1);
    }

    /// A device's account in which `fields` makes one approval node: what
    /// is read of it.
    fn read_back(fields: Record) -> Vec<Approval> {
        let op = SpaceOp::create(NodeKind::Uint(APPROVAL), ROOT, "approval", fields);
        let dir = tempfile::tempdir().unwrap();
        let (paths, config) = crate::testing::set_up(dir.path());
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let d = crate::daemon::Daemon::start(paths, config).await.unwrap();
            let account = d.core().account_id().unwrap();
            d.write_and_push(&account, vec![op]).unwrap();
            let all = approvals(&d.core());
            all
        })
    }

    /// D366: an approval is for one space or for an application. A node
    /// with both, or neither, or one that is no hash, is no approval.
    #[test]
    fn a_malformed_approval_is_none() {
        let base = || fields(&[1; 32], "/bin/l", "Lists").with(5, true);
        let one = read_back(base().with(4, [4u8; 32]));
        assert_eq!(one[0].covers, Covers::Space([4; 32]));
        let app = read_back(base().with(8, [8u8; 32]));
        assert_eq!(
            app[0].covers,
            Covers::Application {
                root: [8; 32],
                chosen: false,
                title: String::new()
            }
        );
        // a field 9 that is no bool is read as the narrower
        let odd = read_back(base().with(8, [8u8; 32]).with(9, 7u64));
        assert!(matches!(
            odd[0].covers,
            Covers::Application { chosen: true, .. }
        ));
        for bad in [
            base(),
            base().with(4, [4u8; 32]).with(8, [8u8; 32]),
            base().with(8, vec![8u8; 31]),
            base().with(4, 1u64).with(8, [8u8; 32]),
        ] {
            assert!(read_back(bad.clone()).is_empty(), "{bad}");
        }
    }

    /// Of more than one approval for one application, as two devices may
    /// make at once, the narrowest is read.
    #[test]
    fn approvals_made_apart_are_read_as_the_narrowest() {
        let one = |chosen, change, revoked| Approval {
            node: [chosen as u8 + 2 * change as u8 + 4 * revoked as u8; 16],
            device: [1; 32],
            program: "/bin/l".into(),
            named: "Lists".into(),
            covers: Covers::Application {
                root: [8; 32],
                chosen,
                title: "Recipes".into(),
            },
            change,
            revoked,
        };
        let read = |all: &[Approval]| {
            let s = standings(all, &[1; 32], "/bin/l").remove(&[8; 32]).unwrap();
            (s.chosen, s.change, s.off, s.nodes.len())
        };
        assert_eq!(read(&[one(false, true, false)]), (false, true, false, 1));
        let two = [one(false, true, false), one(true, false, false)];
        assert_eq!(read(&two), (true, false, false, 2));
        let off = [one(false, true, false), one(false, true, true)];
        assert_eq!(read(&off), (false, true, true, 2));
        // another device's, and another program's, are theirs
        assert!(standings(&two, &[2; 32], "/bin/l").is_empty());
        assert!(standings(&two, &[1; 32], "/bin/m").is_empty());
    }
}
