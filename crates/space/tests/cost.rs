//! What an entry costs as a space grows (`spaces.md#cost`): judged once, an
//! entry costs the same at the twenty-thousandth as at the twentieth.
//!
//! The measurements are `#[ignore]`d: run them optimized, with
//! `cargo test -p cardinal-space --release --test cost -- --ignored --nocapture`.
//! The test that is not ignored checks the same thing by counting instead of
//! timing, so that it holds on any machine.

use std::time::{Duration, Instant};

use cardinal_crypto::{HybridKeyPair, RecoveryPhrase};
use cardinal_identity::{Created, DeviceKeys, IdentityLog};
use cardinal_space::validity::by_rules;
use cardinal_space::{relationship, NodeId, Policy, Profile, SealedEntry, Space, SpaceOp};

struct Person {
    log: IdentityLog,
    enc: HybridKeyPair,
    device: DeviceKeys,
}

fn person(n: u8) -> Person {
    let device = DeviceKeys::generate();
    let Created {
        log, encryption, ..
    } = IdentityLog::create_with(
        RecoveryPhrase::from_entropy(&[n; 32]),
        &device,
        HybridKeyPair::generate(),
    )
    .unwrap();
    Person {
        log,
        enc: encryption,
        device,
    }
}

/// Two people and the space between them, as each of their devices holds it.
struct Pair {
    ana: Person,
    bo: Person,
    a: Space,
    b: Space,
    c: NodeId,
}

fn pair() -> Pair {
    let (ana, bo) = (person(61), person(62));
    let (mut a, genesis) = Space::create_with(
        Profile::RELATIONSHIP,
        Policy::default(),
        &ana.log,
        &ana.device.signing,
        &[ana.enc.public_key(), bo.enc.public_key()],
        relationship::genesis_ops(ana.log.id(), bo.log.id()),
        None,
    )
    .unwrap();
    a.set_identity(bo.log.state());
    let c = relationship::conversation(&a).unwrap();
    let mut b = Space::open_genesis(&genesis, &[&bo.enc], Some(ana.log.state())).unwrap();
    b.set_identity(bo.log.state());
    Pair { ana, bo, a, b, c }
}

impl Pair {
    fn message(&self, n: usize) -> Vec<SpaceOp> {
        vec![relationship::create_message(
            self.c,
            &format!("message {n}"),
        )]
    }

    /// Ana writes and Bo's device takes it, or the other way about. Returns
    /// how long the receiving device took to open, judge and apply it.
    fn exchange(&mut self, n: usize) -> Duration {
        let ops = self.message(n);
        if n % 2 == 0 {
            let s = self
                .a
                .write(&self.ana.log, &self.ana.device.signing, ops, Some(n as u64))
                .unwrap();
            let start = Instant::now();
            self.b.receive(s, &[&self.bo.enc]).unwrap();
            start.elapsed()
        } else {
            let s = self
                .b
                .write(&self.bo.log, &self.bo.device.signing, ops, Some(n as u64))
                .unwrap();
            let start = Instant::now();
            self.a.receive(s, &[&self.ana.enc]).unwrap();
            start.elapsed()
        }
    }

    /// Both write at once, and each then takes the other's: an entry that
    /// does not descend from everything the receiver holds.
    fn at_once(&mut self, n: usize) -> Duration {
        let sa = self
            .a
            .write(
                &self.ana.log,
                &self.ana.device.signing,
                self.message(n),
                Some(n as u64),
            )
            .unwrap();
        let sb = self
            .b
            .write(
                &self.bo.log,
                &self.bo.device.signing,
                self.message(n + 1),
                Some(n as u64),
            )
            .unwrap();
        let start = Instant::now();
        self.b.receive(sa, &[&self.bo.enc]).unwrap();
        let took = start.elapsed();
        self.a.receive(sb, &[&self.ana.enc]).unwrap();
        took
    }
}

fn median(mut v: Vec<Duration>) -> Duration {
    v.sort();
    v[v.len() / 2]
}

/// A stranger's entry: it opens, since whoever wrote it had the key, and
/// counts for nothing. Nobody builds on it, so it stays a head for good.
fn stranger_writes(p: &Pair) -> SealedEntry {
    let eve = person(63);
    let mut copy = Space::open_genesis(
        p.a.sealed(&p.a.id()).unwrap(),
        &[&p.ana.enc],
        Some(p.ana.log.state()),
    )
    .unwrap();
    copy.write(
        &eve.log,
        &eve.device.signing,
        vec![relationship::create_message(p.c, "let me in")],
        None,
    )
    .unwrap()
}

/// An entry is judged once, and applied without looking at the rest: by
/// count, whatever the machine.
#[test]
fn a_long_conversation_applies_each_entry_once() {
    let mut p = pair();
    // someone who is not in it writes into it, early on
    let junk = stranger_writes(&p);
    p.a.receive(junk.clone(), &[&p.ana.enc]).unwrap();
    p.b.receive(junk, &[&p.bo.enc]).unwrap();
    let n = 600;
    for i in 0..n {
        p.exchange(i);
    }
    for space in [&p.a, &p.b] {
        let stats = space.stats();
        // every entry was appended; nothing was worked out again, though a
        // head that is not valid has been there all along
        assert_eq!(stats.recomputed, 0, "{stats:?}");
        assert_eq!(stats.appended, n as u64 + 1, "{stats:?}");
        assert_eq!(space.heads().len(), 1);
        assert_eq!(space.dag().heads().len(), 2);
        assert_eq!(relationship::messages(space).len(), n);
    }
}

/// What is found one entry at a time is what the rules find in all of it,
/// with the stranger's entry there too.
#[test]
fn a_conversation_judged_as_it_goes_is_what_the_rules_find() {
    let mut p = pair();
    let junk = stranger_writes(&p);
    p.a.receive(junk, &[&p.ana.enc]).unwrap();
    for i in 0..40 {
        p.exchange(i);
    }
    let rules = by_rules(p.a.dag(), &[&p.ana.log, &p.bo.log]).unwrap();
    assert!(p.a.validity().valid == rules.valid && rules.valid.len() == 41);
    assert_eq!(p.a.dag().len(), 42);
}

/// What the 2,000th and the 20,000th entry cost in a two-person space, and
/// what running the whole program after each entry cost at sizes where
/// that can still be waited for.
#[test]
#[ignore]
fn cost_of_an_entry_in_a_long_conversation() {
    let mut p = pair();
    let mut window: Vec<Duration> = Vec::new();
    let marks = [200usize, 2_000, 20_000];
    let rules_at = [100usize, 200, 400, 800];
    let total = *marks.last().unwrap();
    for n in 1..=total {
        window.push(p.exchange(n));
        if window.len() > 200 {
            window.remove(0);
        }
        if marks.contains(&n) {
            let apply = median(window.clone());
            let together = median((0..21).map(|i| p.at_once(n * 10 + 2 * i)).collect());
            eprintln!(
                "MEASURE at entry {n}: {apply:?} to take one that builds on everything, \
                 {together:?} to take one written at the same time as another"
            );
        }
        if rules_at.contains(&n) {
            let start = Instant::now();
            let rules = by_rules(p.a.dag(), &[&p.ana.log, &p.bo.log]).unwrap();
            let took = start.elapsed();
            assert!(rules.valid == p.a.validity().valid);
            eprintln!("MEASURE at entry {n}: {took:?} for the whole program, once");
        }
    }
    let stats = p.b.stats();
    eprintln!("MEASURE {stats:?}");
}

/// The same, in a space that holds one entry that is not valid: nobody
/// builds on it, so it is a head for good, and no later entry descends from
/// every head.
#[test]
#[ignore]
fn cost_of_an_entry_beside_one_that_does_not_count() {
    let mut p = pair();
    let junk = stranger_writes(&p);
    p.a.receive(junk.clone(), &[&p.ana.enc]).unwrap();
    p.b.receive(junk, &[&p.bo.enc]).unwrap();
    let mut window: Vec<Duration> = Vec::new();
    for n in 1..=20_000usize {
        window.push(p.exchange(n));
        if window.len() > 200 {
            window.remove(0);
        }
        if [200, 2_000, 20_000].contains(&n) {
            let apply = median(window.clone());
            eprintln!("MEASURE at entry {n}, beside an invalid head: {apply:?} to take one");
        }
    }
    eprintln!("MEASURE {:?}", p.b.stats());
}

/// A space of `n` entries that `ops` gives, by its number and whether it is
/// written without the one before it, each by whoever `by` says. The owner
/// is the first.
fn long_space(
    profile: Profile,
    people: &[Person],
    genesis: Vec<SpaceOp>,
    n: usize,
    mut ops: impl FnMut(&Space, usize) -> (usize, Vec<SpaceOp>),
) -> Space {
    let keys: Vec<_> = people.iter().map(|p| p.enc.public_key()).collect();
    let (mut sp, _) = Space::create_with(
        profile,
        Policy::default(),
        &people[0].log,
        &people[0].device.signing,
        &keys,
        genesis,
        None,
    )
    .unwrap();
    sp.set_identities(people.iter().map(|p| p.log.state()));
    let mut last = Vec::new();
    for i in 1..n {
        let (who, ops) = ops(&sp, i);
        let p = &people[who];
        let apart: &[_] = if i % 97 == 0 { &last } else { &[] };
        let wrote = sp.write_concurrent(
            &p.log,
            &p.device.signing,
            apart,
            ops.clone(),
            Some(i as u64),
        );
        last = vec![match wrote {
            Ok((id, _)) => id,
            Err(_) => {
                sp.write_entry(&p.log, &p.device.signing, ops, None)
                    .unwrap()
                    .0
            }
        }];
    }
    sp
}

/// The space opened again on its entries, one at a time in log order, with
/// what each of the last thousand cost; and what one that comes beside the
/// last costs, which works the state out again.
fn measure(what: &str, sp: &Space, people: &[Person]) {
    let genesis = sp.sealed(&sp.id()).unwrap();
    let open = || {
        let mut s = Space::open_genesis(genesis, &[&people[0].enc], None).unwrap();
        s.set_identities(people.iter().map(|p| p.log.state()));
        s
    };
    let entries: Vec<_> = {
        let order = sp.dag().log_order().iter();
        order.map(|x| sp.entry(x).unwrap().clone()).collect()
    };
    let mut again = open();
    let (mut took, mut whole) = (Vec::new(), Duration::ZERO);
    for e in &entries[1..] {
        let (e, before) = (e.clone(), again.stats().appended);
        let start = Instant::now();
        again.insert_entry(e);
        let one = start.elapsed();
        if again.stats().appended > before {
            whole += one;
            took.push(one);
        }
    }
    assert_eq!(again.state().root_hash(), sp.state().root_hash());
    let n = took.len() as u32;
    let recent = median(took.split_off(took.len().saturating_sub(1000)));
    // Beside the newest entry: the same one, twenty-one times over.
    let mut full = Vec::new();
    for i in 0..21u64 {
        let p = &people[0];
        let (id, _) = again
            .write_entry(&p.log, &p.device.signing, Vec::new(), Some(i))
            .unwrap();
        let start = Instant::now();
        again
            .write_concurrent(&p.log, &p.device.signing, &[id], Vec::new(), Some(i + 1000))
            .unwrap();
        full.push(start.elapsed());
    }
    eprintln!(
        "MEASURE {what}, {} entries: {:?} an entry appended ({recent:?} the median of the last \
         thousand), {:?} the whole worked out again",
        entries.len(),
        whole / n,
        median(full)
    );
}

/// What the state of a group's conversation and of a files space costs at
/// twenty thousand entries, an entry at a time and worked out again.
#[test]
#[ignore]
fn cost_of_a_state_of_twenty_thousand_entries() {
    use cardinal_space::{group, ROOT};
    let n = 20_000;
    let people = [person(61), person(62), person(63)];
    let mut ops = group::genesis_ops(people[0].log.id(), "Family");
    for p in &people[1..] {
        ops.push(SpaceOp::add_member(p.log.id(), group::WRITER));
        ops.push(group::create_member(&p.log.id(), "someone", true));
    }
    let mut mine: Vec<Vec<NodeId>> = vec![Vec::new(); 3];
    let sp = long_space(group::GROUP, &people, ops, n, |sp, i| {
        let who = i % 3;
        let c = relationship::conversation(sp).unwrap();
        // what the one who writes wrote lately
        let last = sp.heads();
        for h in last {
            let e = sp.entry(&h).unwrap();
            let by = people
                .iter()
                .position(|p| p.log.id() == e.author())
                .unwrap();
            for k in 0..e.ops().len() {
                let id = cardinal_space::files::created_node(&h, k);
                if sp.state().node(&id).is_some() {
                    mine[by].push(id);
                }
            }
        }
        let member = {
            let all = group::members(sp);
            all.iter().find_map(|m| m.node).unwrap()
        };
        let op = match i {
            _ if i % 100 == 0 => group::set_member_name(member, &format!("name {i}")),
            _ if i % 40 == 1 && mine[who].len() > 5 => SpaceOp::delete(mine[who].remove(2)),
            _ => relationship::create_message(c, &format!("message {i}")),
        };
        (who, vec![op])
    });
    measure("a group", &sp, &people);

    let one = [person(64)];
    let mut made: Vec<NodeId> = Vec::new();
    let mut folders: Vec<NodeId> = vec![ROOT];
    let genesis = vec![SpaceOp::add_member(one[0].log.id(), group::OWNER)];
    let sp = long_space(Profile::FILES, &one, genesis, n, |sp, i| {
        for h in sp.heads() {
            let id = cardinal_space::files::created_node(&h, 0);
            if let Some(node) = sp.state().node(&id) {
                match node.kind {
                    cardinal_space::NodeKind::Uint(1) => folders.push(id),
                    _ => made.push(id),
                }
            }
        }
        let under = folders[i * 7 % folders.len()];
        let kind = |k| cardinal_space::NodeKind::Uint(k);
        let none = cardinal_encoding::Record::new();
        let op = match i {
            _ if i % 50 == 0 => SpaceOp::create(kind(1), under, "folder", none),
            _ if i % 13 == 0 && !made.is_empty() => {
                SpaceOp::mv(made[i * 31 % made.len()], under, "moved")
            }
            _ if i % 17 == 0 && !made.is_empty() => SpaceOp::delete(made[i * 5 % made.len()]),
            _ => SpaceOp::create(kind(2), under, &format!("file {i}"), none),
        };
        (0, vec![op])
    });
    measure("files", &sp, &one);
}
