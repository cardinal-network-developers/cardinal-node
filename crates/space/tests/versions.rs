//! A file changed on several devices while apart (D383,
//! `profiles.md#mapping-to-a-disk-guidance`): which versions it has, under
//! which names, on every device; and that a save of one leaves the others.

use std::collections::{BTreeMap, BTreeSet};

use cardinal_crypto::{HybridKeyPair, RecoveryPhrase};
use cardinal_identity::{Created, DeviceKeys, IdentityLog, Power};
use cardinal_space::files::{self, Content, Files};
use cardinal_space::{NodeId, Profile, Space, SpaceOp, ROOT};

const NAMES: [&str; 3] = ["ann", "bee", "cat"];

/// One person's devices, each with the space as it has it.
struct Home {
    log: IdentityLog,
    enc: HybridKeyPair,
    keys: Vec<DeviceKeys>,
    at: Vec<Space>,
    file: NodeId,
}

impl Home {
    /// Three devices, all with the file `f.txt` that says `first`.
    fn new() -> Home {
        let first = DeviceKeys::generate();
        let Created {
            mut log,
            encryption: enc,
            ..
        } = IdentityLog::create_with(
            RecoveryPhrase::from_entropy(&[7; 32]),
            &first,
            HybridKeyPair::generate(),
        )
        .unwrap();
        let mut keys = vec![first];
        for _ in 1..NAMES.len() {
            let d = DeviceKeys::generate();
            let ask = d.request(&log.id(), Power::Device).unwrap();
            log.add_key(&keys[0].signing, &ask, Some(&enc)).unwrap();
            log.list_space_key(&d).unwrap();
            keys.push(d);
        }
        let public = [enc.public_key()];
        let (mut a, genesis) =
            Space::create(Profile::FILES, &log, &keys[0].space, &public, Some(1)).unwrap();
        let first = Content::Inline(b"first".to_vec());
        let make = files::create_file(ROOT, "f.txt", &first, 0o644, None);
        let (made, _) = a
            .write_entry(&log, &keys[0].space, vec![make], Some(2))
            .unwrap();
        let mut at = vec![a];
        for _ in 1..NAMES.len() {
            at.push(Space::open_genesis(&genesis, &[&enc], Some(log.state())).unwrap());
        }
        let mut home = Home {
            log,
            enc,
            keys,
            at,
            file: files::created_node(&made, 0),
        };
        home.meet(&[0, 1, 2]);
        home
    }

    fn files(&self, d: usize) -> Files<'_> {
        Files::with_device_names(&self.at[d], |k| {
            let known = self.keys.iter().position(|x| x.key() == *k);
            known.map_or("?".to_owned(), |i| NAMES[i].to_owned())
        })
    }

    fn write(&mut self, d: usize, ops: Vec<SpaceOp>) {
        let time = Some(self.at[d].dag().len() as u64);
        self.at[d]
            .write_entry(&self.log, &self.keys[d].space, ops, time)
            .unwrap();
    }

    /// What the folder shows on a device: names and texts.
    fn shown(&self, d: usize) -> BTreeMap<String, String> {
        let f = self.files(d);
        let listed = f.list(&ROOT).into_iter();
        listed
            .map(|e| {
                let mut all = f.content(&e.node);
                let v = match e.conflict_version {
                    Some(v) => all.into_iter().find(|x| x.id() == v),
                    None => all.pop(),
                };
                let Some(Content::Inline(text)) = v.and_then(|v| v.content) else {
                    panic!("no content of {}", e.name);
                };
                (e.name, String::from_utf8(text).unwrap())
            })
            .collect()
    }

    /// Saves over what a device shows as `name`.
    fn save(&mut self, d: usize, name: &str, text: &str) {
        let ops = {
            let f = self.files(d);
            let content = Content::Inline(text.as_bytes().to_vec());
            let at = f.resolve(name).expect("shown");
            match at.version {
                Some(v) => f.replace_copy(&at.node, v, &content),
                None => {
                    let main = f.content(&at.node).last().map(|v| v.id());
                    f.replace_version(&at.node, main, &content)
                }
            }
        };
        self.write(d, ops);
    }

    /// Deletes what a device shows as `name`, one of several.
    fn delete(&mut self, d: usize, name: &str) {
        let ops = {
            let f = self.files(d);
            let at = f.resolve(name).expect("shown");
            let gone = at
                .version
                .or_else(|| f.content(&at.node).last().map(|v| v.id()));
            f.without_versions(&at.node, |v| Some(*v) == gone, None)
        };
        assert!(!ops.is_empty(), "{name} is one of several");
        self.write(d, ops);
    }

    /// What `from` has reaches `to`, and nothing goes back.
    fn tell(&mut self, from: usize, to: usize) {
        for id in self.at[from].dag().log_order().to_vec() {
            if !self.at[to].dag().contains(&id) {
                let e = self.at[from].sealed(&id).unwrap().clone();
                self.at[to].receive(e, &[&self.enc]).unwrap();
            }
        }
    }

    /// Each of these devices then has what any of them had.
    fn meet(&mut self, who: &[usize]) {
        for &to in who {
            for &from in who {
                self.tell(from, to);
            }
        }
    }

    /// All three show just this.
    fn all_show(&mut self, want: &[(&str, &str)]) {
        self.meet(&[0, 1, 2]);
        let own = |(n, t): &(&str, &str)| (n.to_string(), t.to_string());
        let want: BTreeMap<String, String> = want.iter().map(own).collect();
        for (d, name) in NAMES.iter().enumerate() {
            assert_eq!(self.shown(d), want, "on {name}");
        }
    }
}

/// `f.txt` changed on `ann` and on `bee` while apart. `ann` has heard of
/// bee's change and shows hers under the file's name; `bee` has heard of
/// nothing, and `cat` neither.
fn apart() -> Home {
    loop {
        let mut h = Home::new();
        h.save(0, "f.txt", "ann 1");
        h.save(1, "f.txt", "bee 1");
        h.tell(1, 0);
        // (which is last in log order is chance)
        if h.shown(0)["f.txt"] == "ann 1" {
            return h;
        }
    }
}

const COPY: &str = "f (conflict, bee).txt";

#[test]
fn a_save_leaves_the_copy_and_its_name() {
    let mut h = apart();
    h.save(0, "f.txt", "ann 2");
    h.all_show(&[("f.txt", "ann 2"), (COPY, "bee 1")]);
    for (d, text) in [(0, "ann 3"), (1, "bee 2"), (2, "cat 1"), (0, "ann 4")] {
        h.save(d, "f.txt", text);
        h.all_show(&[("f.txt", text), (COPY, "bee 1")]);
    }
    h.delete(2, COPY);
    h.all_show(&[("f.txt", "ann 4")]);
}

/// Saved again and again while apart, each device leaves one version.
#[test]
fn many_saves_apart_leave_one_version_of_each() {
    let mut h = apart();
    for k in 2..6 {
        h.save(0, "f.txt", &format!("ann {k}"));
        h.save(1, "f.txt", &format!("bee {k}"));
    }
    h.meet(&[0, 1, 2]);
    let texts: BTreeSet<String> = h.shown(2).into_values().collect();
    assert_eq!(texts, ["ann 5", "bee 5"].map(String::from).into());
}

/// `bee` goes on saving what she knows by the file's own name, and has not
/// heard that it is the copy elsewhere: it is the copy still, also where
/// she saved more often.
#[test]
fn a_copy_saved_where_it_is_the_file_stays_the_copy() {
    let mut h = apart();
    h.save(0, "f.txt", "ann 2");
    for k in 2..9 {
        h.save(1, "f.txt", &format!("bee {k}"));
    }
    h.all_show(&[("f.txt", "ann 2"), (COPY, "bee 8")]);
}

/// Both save the main file apart, after they had met: what each saved is
/// there, and what stood beside it.
#[test]
fn apart_again_after_a_conflict_nothing_is_lost() {
    let mut h = apart();
    h.save(0, "f.txt", "ann 2");
    h.meet(&[0, 1, 2]);
    h.save(0, "f.txt", "ann 3");
    h.save(1, "f.txt", "bee's word");
    h.meet(&[0, 1, 2]);
    let shown = h.shown(0);
    let texts: BTreeSet<String> = shown.values().cloned().collect();
    assert_eq!(
        texts,
        ["ann 3", "bee's word", "bee 1"].map(String::from).into()
    );
    assert_eq!(shown[COPY], "bee 1", "what was the copy has its name");
    assert!(h.shown(1) == shown && h.shown(2) == shown);
}

/// A copy deleted on one device does not come back because another, which
/// had not heard, saved the main file and so wrote the copy again; and nor
/// does what was saved over there.
#[test]
fn a_deleted_copy_stays_deleted() {
    let mut h = apart();
    h.save(0, "f.txt", "ann 2");
    h.meet(&[0, 1, 2]);
    h.delete(1, COPY);
    h.save(0, "f.txt", "ann 3");
    h.save(2, "f.txt", "cat 1");
    h.meet(&[0, 1, 2]);
    let texts: BTreeSet<String> = h.shown(1).into_values().collect();
    assert_eq!(texts, ["ann 3", "cat 1"].map(String::from).into());
}

/// Of two versions one device deleted one and another the other: each meant
/// to keep a version, so both stay until somebody looks again.
#[test]
fn two_versions_deleted_apart_are_both_kept() {
    let mut h = apart();
    h.save(0, "f.txt", "ann 2");
    h.meet(&[0, 1, 2]);
    h.delete(0, COPY);
    h.delete(1, "f.txt");
    h.meet(&[0, 1, 2]);
    let s = h.shown(2);
    let texts: BTreeSet<String> = s.values().cloned().collect();
    assert_eq!(texts, ["ann 2", "bee 1"].map(String::from).into());
    assert!(h.shown(0) == s && h.shown(1) == s);
    let copy = s.into_keys().find(|n| n != "f.txt").unwrap();
    h.delete(2, &copy);
    h.meet(&[0, 1, 2]);
    assert_eq!(h.shown(0).len(), 1);
}

#[test]
fn a_copy_is_saved_under_its_own_name() {
    let mut h = apart();
    h.save(0, "f.txt", "ann 2");
    h.meet(&[0, 1, 2]);
    // on a device that did not write it, and while the file is saved
    h.save(2, COPY, "bee's, from cat");
    h.save(0, "f.txt", "ann 3");
    h.all_show(&[("f.txt", "ann 3"), (COPY, "bee's, from cat")]);
    // saved over twice apart it is two copies, and the first has its name
    h.save(1, COPY, "bee 2");
    h.save(0, COPY, "ann's");
    h.meet(&[0, 1, 2]);
    let s = h.shown(2);
    let two = ["bee 2", "ann's"].map(String::from);
    assert!(s.len() == 3 && s["f.txt"] == "ann 3", "{s:?}");
    assert!(two.contains(&s[COPY]), "{s:?}");
    let other = s.keys().find(|n| *n != COPY && *n != "f.txt").unwrap();
    let names = ["f (conflict, ann).txt", "f (conflict, bee 2).txt"];
    assert!(names.contains(&other.as_str()), "{s:?}");
}

#[test]
fn the_same_content_is_one_file() {
    let mut h = Home::new();
    h.save(0, "f.txt", "both");
    h.save(1, "f.txt", "both");
    h.all_show(&[("f.txt", "both")]);
    // and what is saved is the copy's content: the copy is there already
    let mut h = apart();
    h.save(0, "f.txt", "bee 1");
    h.all_show(&[("f.txt", "bee 1")]);
}

/// A device with software from before this writes one value for the file,
/// which settles everything; and what this software writes is to it what
/// has been in the format all along: values standing beside each other.
#[test]
fn a_save_by_older_software_settles_the_conflict() {
    let mut h = apart();
    h.save(0, "f.txt", "ann 2");
    h.meet(&[0, 1, 2]);
    let state = h.at[1].state();
    let values = state.node(&h.file).unwrap().values(files::FILE_CONTENT);
    let texts: Vec<_> = values.iter().map(|v| v.value.clone().unwrap()).collect();
    assert_eq!(texts, ["bee 1", "ann 2"].map(|t| t.as_bytes().into()));
    let old = Content::Inline(b"old".to_vec());
    h.write(1, vec![files::set_content(h.file, &old)]);
    h.all_show(&[("f.txt", "old")]);
}

/// What there should be, told another way: every text a device has heard
/// of, less those that somebody it heard from had saved over or deleted.
#[derive(Clone, Default)]
struct Known {
    all: BTreeSet<String>,
    gone: BTreeSet<String>,
}

impl Known {
    fn there(&self) -> BTreeSet<String> {
        self.all.difference(&self.gone).cloned().collect()
    }
}

struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }
}

#[test]
fn whatever_is_saved_and_deleted_where_all_show_the_same() {
    for seed in 1..=8u64 {
        let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let mut h = Home::new();
        let first = Known {
            all: ["first".to_owned()].into(),
            gone: BTreeSet::new(),
        };
        let mut known = vec![first; NAMES.len()];
        for step in 0..40 {
            let d = rng.below(NAMES.len());
            let before = h.shown(d);
            let names: Vec<&String> = before.keys().collect();
            let name = names[rng.below(names.len())].clone();
            match rng.below(10) {
                0..=4 => {
                    let text = format!("{} {step}", NAMES[d]);
                    h.save(d, &name, &text);
                    let k = &mut known[d];
                    k.gone.insert(before[&name].clone());
                    k.all.insert(text.clone());
                    // just that one changed, and no name
                    let mut want = before.clone();
                    want.insert(name, text);
                    assert_eq!(h.shown(d), want, "seed {seed}, step {step}");
                }
                // (one device alone deletes: where two each delete another
                // version, neither goes, as a test above has it)
                5 if before.len() > 1 && d == 0 => {
                    h.delete(d, &name);
                    known[d].gone.insert(before[&name].clone());
                }
                _ => {
                    let from = rng.below(NAMES.len());
                    h.tell(from, d);
                    let theirs = known[from].clone();
                    known[d].all.extend(theirs.all);
                    known[d].gone.extend(theirs.gone);
                }
            }
            let shown = h.shown(d);
            let texts: BTreeSet<String> = shown.values().cloned().collect();
            assert_eq!(texts, known[d].there(), "seed {seed}, step {step}");
            assert_eq!(texts.len(), shown.len(), "seed {seed}, step {step}");
            assert!(shown.contains_key("f.txt"), "seed {seed}, step {step}");
        }
        h.meet(&[0, 1, 2]);
        let one = h.shown(0);
        assert!(h.shown(1) == one && h.shown(2) == one, "seed {seed}");
    }
}

/// What telling the versions costs in a folder used for long: 20,000
/// entries, 2,000 of them saves of one file that has a copy all the while.
#[test]
#[ignore = "a measurement: run it alone, with --release and --nocapture"]
fn cost_of_telling_versions_after_many_saves() {
    let mut h = apart();
    h.save(0, "f.txt", "ann 2");
    h.meet(&[0, 1]);
    let text = Content::Inline(b"other".to_vec());
    for k in 0..20_000 {
        if k % 10 == 0 {
            h.save(0, "f.txt", &format!("save {k}"));
        } else {
            let name = format!("{k}.txt");
            h.write(0, vec![files::create_file(ROOT, &name, &text, 0o644, None)]);
        }
    }
    let mut each = Vec::new();
    for k in 0..9 {
        h.save(0, "f.txt", &format!("last {k}"));
        let from = std::time::Instant::now();
        assert_eq!(h.files(0).content(&h.file).len(), 2);
        each.push(from.elapsed());
    }
    each.sort();
    let from = std::time::Instant::now();
    assert_eq!(h.files(0).content(&h.file).len(), 2);
    let kept = from.elapsed();
    let from = std::time::Instant::now();
    let ever = h.files(0).ever(&h.file).len();
    eprintln!(
        "{} entries: told again {:?}, kept {kept:?}, the whole history ({ever}) {:?}",
        h.at[0].dag().len(),
        each[4],
        from.elapsed()
    );
}
