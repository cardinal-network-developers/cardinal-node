//! Light holders (`state.md#light-holders`): a device that starts from a
//! checkpoint of its own identity, keeps only what validity needs of the
//! entries before it, and fetches the whole history when something
//! arrives that the checkpoint cannot account for. Being light never
//! changes a result: every test here holds a full copy beside the light
//! one, fed the same entries in the same order, and compares them.

use cardinal_crypto::{HybridKeyPair, RecoveryPhrase};
use cardinal_encoding::Value;
use cardinal_identity::{Created, DeviceKeys, EntryId, IdentityLog, Power};
use cardinal_space::files::{self, Content};
use cardinal_space::group::{self, WRITER};
use cardinal_space::relationship;
use cardinal_space::succession::{self, Verdict};
use cardinal_space::{
    reach_node_id, Checked, EpochKey, LightParts, NodeId, NodeKind, Profile, SealedEntry, Space,
    SpaceOp, Stale, State, ROOT,
};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn shuffle<T>(&mut self, v: &mut [T]) {
        for i in (1..v.len()).rev() {
            let j = self.below(i + 1);
            v.swap(i, j);
        }
    }
}

const NAMES: [&str; 4] = ["a", "b", "a.txt", "c"];

/// Ops of every kind the files profile has, on what the state holds: as
/// `convergence.rs` writes them.
fn random_ops(rng: &mut Rng, st: &State, me: &[u8; 32]) -> Vec<SpaceOp> {
    let reach = reach_node_id(me);
    let mut nodes: Vec<NodeId> = st.nodes().map(|n| n.id).collect();
    nodes.sort();
    let folders: Vec<NodeId> = std::iter::once(ROOT)
        .chain(
            nodes
                .iter()
                .copied()
                .filter(|n| st.node(n).unwrap().kind == NodeKind::Uint(files::FOLDER)),
        )
        .collect();
    let filez: Vec<NodeId> = nodes
        .iter()
        .copied()
        .filter(|n| st.node(n).unwrap().kind == NodeKind::Uint(files::FILE))
        .collect();
    let mut ops = Vec::new();
    for _ in 0..1 + rng.below(4) {
        let folder = folders[rng.below(folders.len())];
        let name = NAMES[rng.below(NAMES.len())];
        let content = Content::Inline(vec![rng.below(256) as u8]);
        let op = match rng.below(26) {
            0..=4 => files::create_folder(folder, name),
            5..=8 => files::create_file(folder, name, &content, 0o644, None),
            9..=12 if !filez.is_empty() => {
                files::set_content(filez[rng.below(filez.len())], &content)
            }
            13..=15 if !nodes.is_empty() => {
                SpaceOp::mv(nodes[rng.below(nodes.len())], folder, name)
            }
            16..=17 if !nodes.is_empty() => SpaceOp::delete(nodes[rng.below(nodes.len())]),
            18..=19 if !nodes.is_empty() => SpaceOp::restore(nodes[rng.below(nodes.len())]),
            20..=21 => {
                let key = 1 + rng.below(2) as u64;
                let value = Some(Value::from(rng.below(256) as u64));
                match rng.below(6) {
                    0 => SpaceOp::set(reach, key, None),
                    1 => SpaceOp::set_beside(reach, key, value),
                    _ => SpaceOp::set(reach, key, value),
                }
            }
            22 if !filez.is_empty() => {
                SpaceOp::set_beside(filez[rng.below(filez.len())], files::FILE_CONTENT, None)
            }
            23 if !nodes.is_empty() => SpaceOp::delete_beside(nodes[rng.below(nodes.len())]),
            24 => SpaceOp::create(NodeKind::Uint(77), folder, name, Default::default()),
            _ => files::create_folder(ROOT, name),
        };
        ops.push(op);
    }
    ops
}

/// One person, several devices, and a files space each holds.
struct World {
    log: IdentityLog,
    enc: HybridKeyPair,
    devices: Vec<DeviceKeys>,
    genesis: SealedEntry,
}

fn world(seed: u8, n: usize) -> (World, Vec<Space>) {
    let d0 = DeviceKeys::generate();
    let Created {
        mut log,
        encryption,
        ..
    } = IdentityLog::create_with(
        RecoveryPhrase::from_entropy(&[seed; 32]),
        &d0,
        HybridKeyPair::generate(),
    )
    .unwrap();
    let mut devices = vec![d0];
    for _ in 1..n {
        let d = DeviceKeys::generate();
        log.add_key(
            &devices[0].signing,
            &d.request(&log.id(), Power::Device).unwrap(),
            Some(&encryption),
        )
        .unwrap();
        log.list_space_key(&d).unwrap();
        devices.push(d);
    }
    let (first, genesis) = Space::create(
        Profile::FILES,
        &log,
        &devices[0].space,
        &[encryption.public_key()],
        None,
    )
    .unwrap();
    let mut spaces = vec![first];
    let w = World {
        log,
        enc: encryption,
        devices,
        genesis,
    };
    for _ in 1..n {
        spaces.push(w.open());
    }
    (w, spaces)
}

impl World {
    fn open(&self) -> Space {
        Space::open_genesis(&self.genesis, &[&self.enc], Some(self.log.state())).unwrap()
    }

    fn write(&self, sp: &mut Space, d: usize, ops: Vec<SpaceOp>) -> EntryId {
        sp.write_entry(&self.log, &self.devices[d].space, ops, Some(1))
            .unwrap()
            .0
    }

    fn folder(&self, sp: &mut Space, d: usize, name: &str) -> EntryId {
        self.write(sp, d, vec![files::create_folder(ROOT, name)])
    }

    /// The device writes a checkpoint and goes light at it.
    fn go_light(&self, sp: &mut Space, d: usize) -> EntryId {
        let (cp, _, _) = sp
            .write_checkpoint(&self.log, &self.devices[d].space, Some(1))
            .unwrap();
        let (frontier, _) = sp.checkpoint_in(&cp).unwrap();
        sp.go_light(&frontier, Some(cp)).unwrap();
        cp
    }

    /// A copy of the log as it was: what a device whose copy lags cites.
    fn copy_log(&self) -> IdentityLog {
        let mut entries = self.log.entries();
        let g = entries.next().unwrap().clone();
        let mut c = IdentityLog::from_genesis(g).unwrap();
        for e in self.log.entries().skip(1) {
            c.insert(e.clone()).unwrap();
        }
        c
    }
}

/// Everything `from` holds whole that `to` does not hold at all, shuffled.
/// Returns how many bytes went.
fn deliver(rng: &mut Rng, from: &Space, to: &mut Space, keys: &HybridKeyPair) -> usize {
    let mut missing: Vec<EntryId> = from
        .dag()
        .log_order()
        .iter()
        .filter(|id| !to.dag().contains(id) && from.sealed(id).is_some())
        .copied()
        .collect();
    rng.shuffle(&mut missing);
    let mut bytes = 0;
    for id in missing {
        let s = from.sealed(&id).unwrap().clone();
        bytes += s.encode().len();
        to.receive(s, &[keys]).unwrap();
    }
    bytes
}

/// What a light holder fetches when it must: every sealed form any of
/// `from` holds whole of what it holds as a skeleton. Then back to full.
fn refetch(light: &mut Space, from: &[&Space], keys: &HybridKeyPair) -> usize {
    let mut bytes = 0;
    for f in from {
        let ids: Vec<EntryId> = light
            .dag()
            .iter()
            .filter(|(_, e)| e.is_skeleton())
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            if let Some(s) = f.sealed(&id) {
                bytes += s.encode().len();
                light.receive(s.clone(), &[keys]).unwrap();
            }
        }
    }
    assert!(light.whole_again(), "nobody held the whole history");
    light.go_full().unwrap();
    bytes
}

/// The new entries of `from` in `to`, in log order: a full copy fed what a
/// light one took.
fn follow(from: &Space, to: &mut Space, keys: &HybridKeyPair) {
    for id in from.dag().log_order().to_vec() {
        if !to.dag().contains(&id) {
            if let Some(s) = from.sealed(&id) {
                to.receive(s.clone(), &[keys]).unwrap();
            }
        }
    }
}

/// A light holder and its full shadow agree on everything they can.
fn agree(light: &Space, full: &Space, what: &str) {
    assert_eq!(
        light.validity().valid,
        full.validity().valid,
        "validity differs: {what}"
    );
    assert_eq!(
        light.current_epoch(),
        full.current_epoch(),
        "epoch differs: {what}"
    );
    let stale = light.light().and_then(|l| l.stale);
    if stale.is_none() {
        assert_eq!(
            light.state().canonical(),
            full.state().canonical(),
            "state differs: {what}"
        );
        assert_eq!(light.heads(), full.heads(), "heads differ: {what}");
    }
}

/// A light holder read back from what it keeps, as after a restart.
fn restart(w: &World, sp: &Space) -> Space {
    let parts = sp.light_parts().unwrap();
    let bytes = parts.encode();
    let back = LightParts::decode(&bytes, sp.id()).unwrap();
    assert_eq!(back, parts, "the parts read back as they were written");
    let mut again = Space::open_genesis(&w.genesis, &[&w.enc], None).unwrap();
    let mut whole: Vec<SealedEntry> = sp.sealed_entries().map(|(_, s)| s.clone()).collect();
    whole.reverse();
    // checked against the log held, then judged all at once (D207)
    let logs = [w.log.state()];
    for s in whole {
        again.receive_against(s, &[&w.enc], &logs).unwrap();
    }
    again.restore_light(back).unwrap();
    again.set_identities([w.log.state()]);
    again.check_light();
    again
}

#[derive(Default, Debug)]
struct Seen {
    went_light: u64,
    compared_light: u64,
    not_after: u64,
    validity: u64,
    restarts: u64,
    removals: u64,
    keeps: u64,
}

/// Two people in one files space. Ana has devices 0 (full) and 1 (the
/// light one); Bo has devices 2 (full, the one that removes and keeps) and
/// 3 (written on, removed now and then, and writing on after that as a
/// thief would). They write, sync in part and in any order, remove and
/// keep; device 1 goes light, again at later checkpoints, restarts, and
/// fetches the whole history when it must. A full copy fed what device 1
/// takes agrees with it at every step.
fn run(seed: u64, steps: usize) -> Seen {
    const L: usize = 1;
    let mut rng = Rng(seed | 1);
    let (ana, ana_enc, ana_devices) = identity(seed as u8, 2);
    let (mut bo, bo_enc, bo_devices) = identity(seed as u8 ^ 0x80, 2);
    let devices: Vec<&DeviceKeys> = ana_devices.iter().chain(bo_devices.iter()).collect();
    let ops = vec![
        SpaceOp::add_member(ana.id(), group::OWNER),
        SpaceOp::add_member(bo.id(), WRITER),
    ];
    let (first, genesis) = Space::create_with(
        Profile::FILES,
        &ana,
        &ana_devices[0].space,
        &[ana_enc.public_key(), bo_enc.public_key()],
        ops,
        None,
    )
    .unwrap();
    let keys_of = |r: usize| if r < 2 { &ana_enc } else { &bo_enc };
    let open = |r: usize, logs: [std::sync::Arc<cardinal_identity::IdentityState>; 2]| {
        let mut sp = Space::open_genesis(&genesis, &[keys_of(r)], None).unwrap();
        sp.set_identities(logs);
        sp
    };
    let mut spaces = vec![first];
    for r in 1..4 {
        spaces.push(open(r, [ana.state(), bo.state()]));
    }
    spaces[0].set_identities([ana.state(), bo.state()]);
    let mut shadow = open(L, [ana.state(), bo.state()]);
    let mut seen = Seen::default();
    let mut removed = false;
    for step in 0..steps {
        let what = format!("seed {seed}, step {step}");
        match rng.below(20) {
            // a write; a removed device goes on writing, as a thief would
            0..=8 => {
                let r = rng.below(4);
                let log = if r < 2 { &ana } else { &bo };
                let ops = random_ops(&mut rng, spaces[r].state(), &log.id());
                if spaces[r].heads().is_empty() {
                    continue;
                }
                let _ = spaces[r].write(log, &devices[r].space, ops, Some(1));
            }
            // some of what one holds reaches another
            9..=13 => {
                let (r, s) = (rng.below(4), rng.below(4));
                if r == s {
                    continue;
                }
                let from = std::mem::replace(&mut spaces[s], open(s, [ana.state(), bo.state()]));
                deliver(&mut rng, &from, &mut spaces[r], keys_of(r));
                spaces[s] = from;
            }
            // device 1 goes light, or again at a later checkpoint
            14..=15 => {
                let stale = spaces[L].light().and_then(|l| l.stale);
                if stale.is_none() && !spaces[L].heads().is_empty() {
                    let (cp, _, _) = spaces[L]
                        .write_checkpoint(&ana, &devices[L].space, Some(1))
                        .unwrap();
                    let (frontier, _) = spaces[L].checkpoint_in(&cp).unwrap();
                    spaces[L].go_light(&frontier, Some(cp)).unwrap();
                    seen.went_light += 1;
                }
            }
            // Bo removes device 3: every copy learns it at once
            16 if !removed => {
                bo.remove_key(&devices[2].signing, &devices[3].key())
                    .unwrap();
                removed = true;
                seen.removals += 1;
                for sp in spaces.iter_mut().chain(std::iter::once(&mut shadow)) {
                    sp.set_identity(bo.state());
                }
            }
            // Bo keeps some of device 3's work
            17 if removed => {
                let key = devices[3].space_key();
                let by: Vec<EntryId> = spaces[2]
                    .dag()
                    .iter()
                    .filter(|(_, e)| e.signer() == key)
                    .map(|(id, _)| *id)
                    .collect();
                if let Some(x) = by.get(rng.below(by.len().max(1))) {
                    let keep = SpaceOp::keep(key, &[*x]);
                    let _ = spaces[2].write_keeps(&bo, &devices[2].space, vec![keep], None);
                    seen.keeps += 1;
                }
            }
            // device 1 restarts
            18 if spaces[L].light().is_some() => {
                let parts = spaces[L].light_parts().unwrap();
                let back = LightParts::decode(&parts.encode(), spaces[L].id()).unwrap();
                assert_eq!(back, parts, "read back, {what}");
                let mut again = Space::open_genesis(&genesis, &[&ana_enc], None).unwrap();
                let mut whole: Vec<SealedEntry> =
                    spaces[L].sealed_entries().map(|(_, s)| s.clone()).collect();
                rng.shuffle(&mut whole);
                let logs = [ana.state(), bo.state()];
                for s in whole {
                    again.receive_against(s, &[&ana_enc], &logs).unwrap();
                }
                again.restore_light(back).unwrap();
                again.set_identities([ana.state(), bo.state()]);
                again.check_light();
                agree(&again, &spaces[L], &format!("restart, {what}"));
                assert_eq!(again.light(), spaces[L].light(), "restart, {what}");
                spaces[L] = again;
                seen.restarts += 1;
            }
            _ => {}
        }
        follow(&spaces[L], &mut shadow, &ana_enc);
        agree(&spaces[L], &shadow, &what);
        if let Some(l) = spaces[L].light() {
            match l.stale {
                None => seen.compared_light += 1,
                Some(why) => {
                    match why {
                        Stale::NotAfter(_) => seen.not_after += 1,
                        Stale::Validity(_) => seen.validity += 1,
                        Stale::Succeeded => unreachable!("files spaces are not succeeded here"),
                    }
                    let mut light =
                        std::mem::replace(&mut spaces[L], open(L, [ana.state(), bo.state()]));
                    let others: Vec<&Space> = spaces.iter().collect();
                    refetch(&mut light, &others, &ana_enc);
                    spaces[L] = light;
                    agree(&spaces[L], &shadow, &format!("fetched back, {what}"));
                }
            }
        }
    }
    // everyone gets everything
    for r in 0..4 {
        for s in 0..4 {
            if r != s {
                let from = std::mem::replace(&mut spaces[s], open(s, [ana.state(), bo.state()]));
                deliver(&mut rng, &from, &mut spaces[r], keys_of(r));
                spaces[s] = from;
            }
        }
    }
    follow(&spaces[L], &mut shadow, &ana_enc);
    agree(&spaces[L], &shadow, &format!("seed {seed}, at the end"));
    if spaces[L].light().is_some_and(|l| l.stale.is_some()) {
        let mut light = std::mem::replace(&mut spaces[L], open(L, [ana.state(), bo.state()]));
        let others: Vec<&Space> = spaces.iter().collect();
        refetch(&mut light, &others, &ana_enc);
        spaces[L] = light;
    }
    agree(
        &spaces[L],
        &shadow,
        &format!("seed {seed}, at the very end"),
    );
    assert_eq!(
        spaces[L].state().canonical(),
        spaces[0].state().canonical(),
        "seed {seed}: the light device and a full one see the same"
    );
    seen
}

/// An identity with `n` devices, the first its admin.
fn identity(seed: u8, n: usize) -> (IdentityLog, HybridKeyPair, Vec<DeviceKeys>) {
    let d0 = DeviceKeys::generate();
    let Created {
        mut log,
        encryption,
        ..
    } = IdentityLog::create_with(
        RecoveryPhrase::from_entropy(&[seed; 32]),
        &d0,
        HybridKeyPair::generate(),
    )
    .unwrap();
    let mut devices = vec![d0];
    for _ in 1..n {
        let d = DeviceKeys::generate();
        log.add_key(
            &devices[0].signing,
            &d.request(&log.id(), Power::Device).unwrap(),
            Some(&encryption),
        )
        .unwrap();
        log.list_space_key(&d).unwrap();
        devices.push(d);
    }
    (log, encryption, devices)
}

#[test]
fn a_light_holder_agrees_with_a_full_one() {
    let mut total = Seen::default();
    for seed in 1..=32 {
        let s = run(seed, 160);
        total.went_light += s.went_light;
        total.compared_light += s.compared_light;
        total.not_after += s.not_after;
        total.validity += s.validity;
        total.restarts += s.restarts;
        total.removals += s.removals;
        total.keeps += s.keeps;
    }
    eprintln!("{total:?}");
    // the histories exercise what they are meant to
    assert!(
        total.went_light > 0 && total.compared_light > 0,
        "{total:?}"
    );
    assert!(total.not_after > 0 && total.validity > 0, "{total:?}");
    assert!(total.restarts > 0 && total.keeps > 0, "{total:?}");
}

// ------------------------------------------------------------ triggers

/// Device 3 writes `n` entries nobody else of the person builds on.
fn unwitnessed(w: &World, sp: &mut Space, n: usize) -> Vec<EntryId> {
    (0..n)
        .map(|i| w.folder(sp, 3, &format!("by 3, {i}")))
        .collect()
}

/// A light copy (device 1) and its full shadow of what device 0 holds.
fn light_and_shadow(w: &World, of: &Space) -> (Space, Space) {
    let mut rng = Rng(7);
    let mut light = w.open();
    deliver(&mut rng, of, &mut light, &w.enc);
    let mut shadow = w.open();
    deliver(&mut rng, of, &mut shadow, &w.enc);
    w.go_light(&mut light, 1);
    follow(&light, &mut shadow, &w.enc);
    agree(&light, &shadow, "just gone light");
    (light, shadow)
}

/// An epoch begun beside the checkpoint is the one to write in, though the
/// entry that began it is held back: as after a restart.
#[test]
fn an_epoch_begun_beside_the_frontier_is_the_current_one() {
    let (w, mut spaces) = world(12, 4);
    let mut rng = Rng(5);
    w.folder(&mut spaces[0], 0, "first");
    let first = std::mem::replace(&mut spaces[0], w.open());
    deliver(&mut rng, &first, &mut spaces[2], &w.enc);
    spaces[0] = first;
    w.folder(&mut spaces[0], 0, "second");
    let (mut light, mut shadow) = light_and_shadow(&w, &spaces[0]);
    let was = light.current_epoch();
    let (begun, _) = spaces[2]
        .rotate(
            &w.log,
            &w.devices[2].space,
            &[w.enc.public_key()],
            vec![],
            Some(1),
        )
        .unwrap();
    light.receive(begun.clone(), &[&w.enc]).unwrap();
    shadow.receive(begun, &[&w.enc]).unwrap();
    assert!(matches!(
        light.light().unwrap().stale,
        Some(Stale::NotAfter(_))
    ));
    assert_ne!(light.current_epoch(), was);
    agree(&light, &shadow, "an epoch begun beside");
    agree(&restart(&w, &light), &shadow, "and after a restart");
}

/// An epoch of a light holder's own, begun beside one it holds back, is the
/// current one only where every other holder says so too: which of the two
/// it is goes by the log's order, which is chance here and uneven: rounds are
/// tried until both have come, and some more in any case.
#[test]
fn an_epoch_of_ones_own_beside_one_held_back_is_settled_as_by_all() {
    let (w, mut spaces) = world(14, 4);
    let mut rng = Rng(7);
    w.folder(&mut spaces[0], 0, "first");
    let first = std::mem::replace(&mut spaces[0], w.open());
    deliver(&mut rng, &first, &mut spaces[2], &w.enc);
    spaces[0] = first;
    w.folder(&mut spaces[0], 0, "second");
    let to = [w.enc.public_key()];
    let (mut theirs, mut own) = (0, 0);
    for round in 0..300 {
        if round >= 12 && theirs > 0 && own > 0 {
            break;
        }
        let (mut light, mut shadow) = light_and_shadow(&w, &spaces[0]);
        let mut beside = w.open();
        deliver(&mut rng, &spaces[2], &mut beside, &w.enc);
        let by = &w.devices[2].space;
        let (begun, _) = beside.rotate(&w.log, by, &to, vec![], Some(1)).unwrap();
        light.receive(begun.clone(), &[&w.enc]).unwrap();
        shadow.receive(begun, &[&w.enc]).unwrap();
        let held_back = light.current_epoch();
        let by = &w.devices[0].space;
        let (mine, _) = light.rotate(&w.log, by, &to, vec![], Some(2)).unwrap();
        shadow.receive(mine, &[&w.enc]).unwrap();
        match light.current_epoch() == held_back {
            true => theirs += 1,
            false => own += 1,
        }
        agree(&light, &shadow, &format!("round {round}"));
    }
    assert!(
        theirs > 0 && own > 0,
        "{theirs} of theirs, {own} of its own"
    );
}

#[test]
fn an_entry_that_does_not_descend_from_the_frontier_is_held_back() {
    let (w, mut spaces) = world(11, 4);
    let mut rng = Rng(3);
    for i in 0..10 {
        w.folder(&mut spaces[0], 0, &format!("f{i}"));
    }
    // device 2 has the history up to here, and is then away
    let first = std::mem::replace(&mut spaces[0], w.open());
    deliver(&mut rng, &first, &mut spaces[2], &w.enc);
    spaces[0] = first;
    for i in 0..10 {
        w.folder(&mut spaces[0], 0, &format!("g{i}"));
    }
    let (mut light, mut shadow) = light_and_shadow(&w, &spaces[0]);
    assert!(light.light().unwrap().skeletons > 0);
    // what it wrote while away comes in with old parents
    let late = w.folder(&mut spaces[2], 2, "written while away");
    deliver(&mut rng, &spaces[2], &mut light, &w.enc);
    follow(&light, &mut shadow, &w.enc);
    assert_eq!(light.light().unwrap().stale, Some(Stale::NotAfter(late)));
    // held back, as if it had not come: not applied, and no parent of
    // what the light device writes
    assert!(light
        .state()
        .nodes()
        .all(|n| n.name != "written while away"));
    let mine = w.folder(&mut light, 1, "mine");
    assert!(!light.dag().is_ancestor(&late, &mine));
    follow(&light, &mut shadow, &w.enc);
    agree(&light, &shadow, "held back");
    // it fetches the whole history, and then agrees in full
    let fetched = refetch(&mut light, &[&spaces[0]], &w.enc);
    assert!(fetched > 0);
    assert!(light.light().is_none());
    agree(&light, &shadow, "fetched back");
    assert!(light
        .state()
        .nodes()
        .any(|n| n.name == "written while away"));
    // and starts again from a new checkpoint
    w.go_light(&mut light, 1);
    follow(&light, &mut shadow, &w.enc);
    agree(&light, &shadow, "light again");
}

#[test]
fn a_keep_of_work_before_the_checkpoint_is_a_trigger() {
    let (mut w, mut spaces) = world(12, 4);
    w.folder(&mut spaces[0], 0, "start");
    let mut rng = Rng(4);
    let first = std::mem::replace(&mut spaces[0], w.open());
    deliver(&mut rng, &first, &mut spaces[3], &w.enc);
    spaces[0] = first;
    let by3 = unwitnessed(&w, &mut spaces[3], 3);
    let three = std::mem::replace(&mut spaces[3], w.open());
    deliver(&mut rng, &three, &mut spaces[0], &w.enc);
    spaces[3] = three;
    // device 3 is lost before anyone of the person built on its work
    w.log
        .remove_key(&w.devices[0].signing, &w.devices[3].key())
        .unwrap();
    spaces[0].set_identity(w.log.state());
    assert!(!spaces[0].validity().is_valid(&by3[0]), "unwitnessed");
    w.folder(&mut spaces[0], 0, "after");
    let (mut light, mut shadow) = light_and_shadow(&w, &spaces[0]);
    // the person keeps the first of it
    let keep = SpaceOp::keep(w.devices[3].space_key(), &[by3[0]]);
    let (kept, _) = spaces[0]
        .write_keeps(&w.log, &w.devices[0].space, vec![keep], None)
        .unwrap();
    deliver(&mut rng, &spaces[0], &mut light, &w.enc);
    follow(&light, &mut shadow, &w.enc);
    assert!(light.validity().is_valid(&by3[0]));
    // device 3's work was neither valid nor built on: not before the
    // frontier, and held back, until the keep made it count
    assert_eq!(light.light().unwrap().stale, Some(Stale::NotAfter(by3[0])));
    agree(&light, &shadow, "kept");
    refetch(&mut light, &[&spaces[0]], &w.enc);
    agree(&light, &shadow, "fetched back after a keep");
    // light again, the keep is before the checkpoint, and kept whole: it is
    // the trail, given to whoever holds the space (`spaces.md#following`)
    w.folder(&mut spaces[0], 0, "built on the keep");
    deliver(&mut rng, &spaces[0], &mut light, &w.enc);
    w.go_light(&mut light, 1);
    let l = light.light().unwrap();
    assert!(l.skeletons > 0, "{l:?}");
    assert!(light.dag().get(&kept).is_some_and(|e| !e.is_skeleton()));
    assert!(light.sealed(&kept).is_some());
}

#[test]
fn a_witness_that_cites_an_old_head_is_a_trigger() {
    let (mut w, mut spaces) = world(13, 4);
    w.folder(&mut spaces[0], 0, "start");
    let mut rng = Rng(5);
    let first = std::mem::replace(&mut spaces[0], w.open());
    deliver(&mut rng, &first, &mut spaces[3], &w.enc);
    spaces[0] = first;
    let by3 = unwitnessed(&w, &mut spaces[3], 2);
    let three = std::mem::replace(&mut spaces[3], w.open());
    deliver(&mut rng, &three, &mut spaces[0], &w.enc);
    deliver(&mut rng, &three, &mut spaces[2], &w.enc);
    spaces[3] = three;
    // device 2's copy of the log lags: it has not heard of the removal
    let lagging = w.copy_log();
    w.log
        .remove_key(&w.devices[0].signing, &w.devices[3].key())
        .unwrap();
    spaces[0].set_identity(w.log.state());
    w.folder(&mut spaces[0], 0, "after");
    let (mut light, mut shadow) = light_and_shadow(&w, &spaces[0]);
    // device 2 builds on device 3's work, citing the head before the
    // removal: a witness, which makes that work count
    let (late, _) = spaces[2]
        .write_entry(
            &lagging,
            &w.devices[2].space,
            vec![files::create_folder(ROOT, "on 3's work")],
            Some(1),
        )
        .unwrap();
    deliver(&mut rng, &spaces[2], &mut light, &w.enc);
    follow(&light, &mut shadow, &w.enc);
    assert!(light.validity().is_valid(&by3[1]));
    let stale = light.light().unwrap().stale;
    assert!(
        matches!(stale, Some(Stale::Validity(_)) | Some(Stale::NotAfter(_))),
        "{stale:?}"
    );
    assert!(light.validity().is_valid(&late));
    agree(&light, &shadow, "witnessed");
    refetch(&mut light, &[&spaces[0], &spaces[2]], &w.enc);
    agree(&light, &shadow, "fetched back after a witness");
}

#[test]
fn a_removal_is_a_trigger_where_it_changes_what_counts() {
    // device 3's work, unwitnessed, counts until device 3 is removed
    let (mut w, mut spaces) = world(14, 4);
    w.folder(&mut spaces[0], 0, "start");
    let mut rng = Rng(6);
    let first = std::mem::replace(&mut spaces[0], w.open());
    deliver(&mut rng, &first, &mut spaces[3], &w.enc);
    spaces[0] = first;
    let by3 = unwitnessed(&w, &mut spaces[3], 2);
    let three = std::mem::replace(&mut spaces[3], w.open());
    deliver(&mut rng, &three, &mut spaces[0], &w.enc);
    spaces[3] = three;
    let (mut light, mut shadow) = light_and_shadow(&w, &spaces[0]);
    assert!(light.validity().is_valid(&by3[0]));
    // a light copy that went light before anything of the person's built
    // on device 3's work
    let mut early = w.open();
    deliver(&mut rng, &spaces[3], &mut early, &w.enc);
    let mut early_shadow = w.open();
    deliver(&mut rng, &spaces[3], &mut early_shadow, &w.enc);
    // early goes light at a local checkpoint of the heads it holds,
    // written by nobody: the state there, worked out here
    let heads = early.heads();
    early.go_light(&heads, None).unwrap();
    agree(&early, &early_shadow, "light, by 3's work");
    w.log
        .remove_key(&w.devices[0].signing, &w.devices[3].key())
        .unwrap();
    for s in [&mut early, &mut early_shadow, &mut light, &mut shadow] {
        s.set_identity(w.log.state());
    }
    // device 3's work no longer counts where nothing else of the person's
    // built on it
    assert!(!early.validity().is_valid(&by3[0]));
    assert!(matches!(
        early.light().unwrap().stale,
        Some(Stale::Validity(_))
    ));
    agree(&early, &early_shadow, "removed");
    refetch(&mut early, &[&spaces[3]], &w.enc);
    agree(&early, &early_shadow, "fetched back after a removal");
    // where device 1's checkpoint built on it, it was witnessed, and the
    // removal changes nothing: no trigger
    assert!(light.validity().is_valid(&by3[0]));
    assert_eq!(light.light().unwrap().stale, None);
    agree(&light, &shadow, "a removal that changes nothing");
}

#[test]
fn a_restart_with_a_changed_log_finds_what_changed() {
    let (mut w, mut spaces) = world(15, 4);
    let mut rng = Rng(8);
    w.folder(&mut spaces[3], 3, "by 3");
    let three = std::mem::replace(&mut spaces[3], w.open());
    deliver(&mut rng, &three, &mut spaces[1], &w.enc);
    spaces[3] = three;
    let heads = spaces[1].heads();
    spaces[1].go_light(&heads, None).unwrap();
    assert_eq!(spaces[1].light().unwrap().stale, None);
    let again = restart(&w, &spaces[1]);
    assert_eq!(again.light().unwrap().stale, None);
    // the removal arrives while device 1 is not running
    w.log
        .remove_key(&w.devices[0].signing, &w.devices[3].key())
        .unwrap();
    let again = restart(&w, &spaces[1]);
    assert!(matches!(
        again.light().unwrap().stale,
        Some(Stale::Validity(_))
    ));
}

#[test]
fn a_succession_is_a_trigger() {
    let mut ana = person(21);
    let bo = person(22);
    let mut ops = group::genesis_ops(ana.id(), "Family");
    ops.push(SpaceOp::add_member(bo.id(), WRITER));
    ops.push(group::create_member(&bo.id(), "Bo", true));
    let (mut a, g) = Space::create_with(
        group::GROUP,
        &ana.log,
        &ana.device.space,
        &[ana.enc.public_key(), bo.enc.public_key()],
        ops,
        Some(1),
    )
    .unwrap();
    let logs = [ana.log.state(), bo.log.state()];
    a.set_identities(logs.iter().cloned());
    let mut b = Space::open_genesis(&g, &[&bo.enc], None).unwrap();
    b.set_identities(logs.iter().cloned());
    let mut b_full = Space::open_genesis(&g, &[&bo.enc], None).unwrap();
    b_full.set_identities(logs.iter().cloned());
    for i in 0..20 {
        ana.says(&mut a, &format!("hello {i}"));
    }
    let mut rng = Rng(9);
    deliver(&mut rng, &a, &mut b, &bo.enc);
    deliver(&mut rng, &a, &mut b_full, &bo.enc);
    // Bo's device goes light at a checkpoint of Bo's own
    let (cp, _, _) = b
        .write_checkpoint(&bo.log, &bo.device.space, Some(1))
        .unwrap();
    let (frontier, _) = b.checkpoint_in(&cp).unwrap();
    b.go_light(&frontier, Some(cp)).unwrap();
    follow(&b, &mut b_full, &bo.enc);
    agree(&b, &b_full, "light in a group");
    deliver(&mut rng, &b, &mut a, &ana.enc);
    // Ana checks Bo's checkpoint against the history she holds
    assert_eq!(a.check_checkpoint(&cp), Checked::Holds);
    // Ana succeeds the group with both of them in it
    let cut = a.heads();
    let all = |w: &[u8; 32]| [&ana.log, &bo.log].into_iter().find(|l| l.id() == *w);
    let pinned = succession::judged_with(&a, &cut, all);
    let states = succession::pinned_states(&pinned, all).unwrap();
    let at_cut = a.state_at(&cut, states, &[ana.id(), bo.id()]).unwrap();
    let from = cardinal_space::entry::Succession {
        succeeds: Some(a.id()),
        initial_state: Some(cardinal_encoding::Record::new().with(1, at_cut.root_hash())),
        cut: cut.clone(),
        judged_with: pinned.clone(),
        ..Default::default()
    };
    let (s, _) = Space::create_successor(
        group::GROUP,
        &from,
        EpochKey::generate(),
        State::from_canonical(group::GROUP, &at_cut.canonical()).unwrap(),
        &ana.log,
        &ana.device.space,
        &[ana.enc.public_key(), bo.enc.public_key()],
        vec![
            SpaceOp::add_member(ana.id(), group::OWNER),
            SpaceOp::add_member(bo.id(), WRITER),
        ],
        Some(2),
    )
    .unwrap();
    a.write(
        &ana.log,
        &ana.device.space,
        vec![SpaceOp::succeed_naming(s.id(), &[], [0; 32])],
        Some(3),
    )
    .unwrap();
    deliver(&mut rng, &a, &mut b, &bo.enc);
    follow(&b, &mut b_full, &bo.enc);
    assert_eq!(b.light().unwrap().stale, Some(Stale::Succeeded));
    // the state at the cut cannot be told from a checkpoint
    let states = succession::pinned_states(&pinned, all).unwrap();
    assert!(b.state_at(&cut, states, &[ana.id(), bo.id()]).is_err());
    refetch(&mut b, &[&a], &bo.enc);
    agree(&b, &b_full, "a succession, fetched back");
    let states = succession::pinned_states(&pinned, all).unwrap();
    let mine = b.state_at(&cut, states, &[ana.id(), bo.id()]).unwrap();
    assert_eq!(mine.canonical(), at_cut.canonical());
    let mut s_bo = s;
    s_bo.set_identities(logs.iter().cloned());
    assert_eq!(
        succession::verdict(&b, &s_bo, &bo.id(), false),
        Verdict::Follow
    );
    let _ = &mut ana;
}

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

impl Person {
    fn id(&self) -> [u8; 32] {
        self.log.id()
    }

    fn says(&self, sp: &mut Space, text: &str) -> EntryId {
        let c = relationship::conversation(sp).unwrap();
        let op = relationship::create_message(c, text);
        sp.write_entry(&self.log, &self.device.space, vec![op], Some(1))
            .unwrap()
            .0
    }
}

// ------------------------------------------------------------ what it saves

/// What a space keeps, in bytes: the sealed forms held whole; and of a
/// light holder's own file, the skeletons with their tables, the sealed ids
/// held by id, and the state at the checkpoint.
#[derive(Debug, Default)]
struct Kept {
    whole: usize,
    skeletons: usize,
    by_id: usize,
    state: usize,
}

impl Kept {
    fn of(sp: &Space) -> Kept {
        let whole = sp.sealed_entries().map(|(_, s)| s.encode().len()).sum();
        let Some(p) = sp.light_parts() else {
            return Kept {
                whole,
                ..Kept::default()
            };
        };
        let all = p.encode().len();
        let state = p.state.encode().len();
        let by_id = 32 * p.by_id.len();
        Kept {
            whole,
            skeletons: all - state - by_id,
            by_id,
            state,
        }
    }

    fn total(&self) -> usize {
        self.whole + self.skeletons + self.by_id + self.state
    }
}

/// `n` entries by two of a person's devices in turn, syncing every 50:
/// each a new file of `len` bytes (a conversation, whose state is all of
/// it), or with `edits`, a new version of one of ten files (a document
/// worked on, whose state is ten files).
fn long_history(n: usize, len: usize, edits: bool) -> (World, Vec<Space>) {
    let (w, mut spaces) = world(31, 3);
    let mut rng = Rng(10);
    let text: String = "x".repeat(len);
    let folder = w.folder(&mut spaces[0], 0, "here");
    let here = cardinal_space::files::created_node(&folder, 0);
    let mut docs = Vec::new();
    if edits {
        for i in 0..10 {
            let c = Content::Inline(vec![b'-'; len]);
            let e = w.write(
                &mut spaces[0],
                0,
                vec![files::create_file(
                    here,
                    &format!("doc{i}"),
                    &c,
                    0o644,
                    None,
                )],
            );
            docs.push(cardinal_space::files::created_node(&e, 0));
        }
    }
    let (a, b) = spaces.split_at_mut(1);
    deliver(&mut rng, &a[0], &mut b[0], &w.enc);
    for i in 0..n {
        let d = i % 2;
        let content = Content::Inline(format!("{i} {text}").into_bytes()[..len].to_vec());
        let op = if edits {
            files::set_content(docs[rng.below(docs.len())], &content)
        } else {
            files::create_file(here, &format!("m{i}"), &content, 0o644, None)
        };
        w.write(&mut spaces[d], d, vec![op]);
        if i % 50 == 49 {
            let (a, b) = spaces.split_at_mut(1);
            deliver(&mut rng, &a[0], &mut b[0], &w.enc);
            deliver(&mut rng, &b[0], &mut a[0], &w.enc);
        }
    }
    let (a, b) = spaces.split_at_mut(1);
    deliver(&mut rng, &a[0], &mut b[0], &w.enc);
    deliver(&mut rng, &b[0], &mut a[0], &w.enc);
    (w, spaces)
}

#[test]
fn a_light_holder_keeps_less_of_a_long_history() {
    for (n, len, edits) in [
        (1000usize, 80usize, false),
        (1000, 400, false),
        (1000, 400, true),
    ] {
        let (w, mut spaces) = long_history(n, len, edits);
        let full = Kept::of(&spaces[0]).total();
        let mut shadow = w.open();
        let mut rng = Rng(11);
        deliver(&mut rng, &spaces[0], &mut shadow, &w.enc);
        w.go_light(&mut spaces[0], 0);
        follow(&spaces[0], &mut shadow, &w.enc);
        agree(&spaces[0], &shadow, "a long history");
        let kept = Kept::of(&spaces[0]);
        let l = spaces[0].light().unwrap();
        let what = if edits { "edits" } else { "new files" };
        eprintln!(
            "{n} {what} of {len} bytes: full {full} bytes ({} an entry); light {} ({} an \
             entry): {kept:?}; {} skeletons ({} bytes each), {} by id",
            full / n,
            kept.total(),
            kept.total() / n,
            l.skeletons,
            kept.skeletons / l.skeletons.max(1),
            l.by_id
        );
        assert!(kept.total() < full, "{kept:?} against {full}");
        // what the light holder keeps of each entry is a fraction of it
        assert!(
            kept.skeletons + kept.by_id < full / 3,
            "{kept:?} against {full}"
        );
        if edits {
            assert!(kept.total() < full / 3, "{kept:?} against {full}");
        }
        // and it goes on: more entries, applied on the checkpoint
        for i in 0..100 {
            w.folder(&mut spaces[1], 1, &format!("later {i}"));
        }
        let (a, b) = spaces.split_at_mut(1);
        deliver(&mut rng, &b[0], &mut a[0], &w.enc);
        follow(&spaces[0], &mut shadow, &w.enc);
        agree(&spaces[0], &shadow, "after the checkpoint");
        assert_eq!(spaces[0].light().unwrap().stale, None);
    }
}

#[test]
fn a_new_device_joins_light_from_its_own_checkpoint() {
    for edits in [false, true] {
        let (w, mut spaces) = long_history(1000, 200, edits);
        // device 0, a full holder, writes a checkpoint as history grows
        let (cp, _, _) = spaces[0]
            .write_checkpoint(&w.log, &w.devices[0].space, Some(1))
            .unwrap();
        for i in 0..50 {
            w.folder(&mut spaces[0], 0, &format!("after {i}"));
        }
        // device 2 is new: it fetches what there is
        let mut rng = Rng(12);
        let mut joining = w.open();
        let fetched = deliver(&mut rng, &spaces[0], &mut joining, &w.enc);
        let mut full = w.open();
        deliver(&mut rng, &spaces[0], &mut full, &w.enc);
        // it takes the person's latest checkpoint, checks it, and starts
        // there
        let mine = joining.checkpoints_by(&w.log.id());
        assert_eq!(mine.last(), Some(&cp));
        assert_eq!(joining.check_checkpoint(&cp), Checked::Holds);
        let (frontier, _) = joining.checkpoint_in(&cp).unwrap();
        joining.go_light(&frontier, Some(cp)).unwrap();
        agree(&joining, &full, "joined light");
        let kept = Kept::of(&joining);
        let all = Kept::of(&full).total();
        eprintln!(
            "joining ({}): fetched {fetched} bytes, as a full device does ({all} held); keeps \
             {} after its checkpoint: {kept:?}",
            if edits { "edits" } else { "new files" },
            kept.total()
        );
        assert!(kept.total() < all);
        // what it fetches, a full device fetches too: each entry has to be
        // opened once, to know its id, parents, author and control ops
        let genesis = w.genesis.encode().len();
        assert_eq!(fetched + genesis, all);
    }
}

#[test]
fn a_false_checkpoint_is_refused() {
    let (w, mut spaces) = world(41, 2);
    w.folder(&mut spaces[0], 0, "a");
    let heads = spaces[0].heads();
    // a checkpoint whose root is not the state's
    let op = SpaceOp::checkpoint(&heads, [9; 32]);
    let cp = w.write(&mut spaces[0], 0, vec![op]);
    assert_eq!(spaces[0].check_checkpoint(&cp), Checked::Differs);
    assert!(spaces[0].go_light(&heads, Some(cp)).is_err());
    assert!(spaces[0].light().is_none());
    let folder = w.folder(&mut spaces[0], 0, "b");
    assert_eq!(spaces[0].check_checkpoint(&folder), Checked::NotACheckpoint);
    // one that gives no root and no state blob is no checkpoint at all:
    // fields 2 and 3 are always there (D203 #2)
    let heads = spaces[0].heads();
    let bare = cardinal_encoding::Record::new().with(0, 37u32).with(
        1,
        Value::list(heads.iter().map(|h| Value::from(h.to_vec()))),
    );
    let none = w.write(&mut spaces[0], 0, vec![SpaceOp::from_record(bare)]);
    assert_eq!(spaces[0].check_checkpoint(&none), Checked::NotACheckpoint);
}

/// In a group only an admin's word on its settings counts
/// (`profiles.md#group`): a light holder counts it as a full one does,
/// before its checkpoint and after.
#[test]
fn a_groups_settings_count_on_a_light_holder_as_on_a_full_one() {
    let ana = person(51);
    let bo = person(52);
    let mut ops = group::genesis_ops(ana.id(), "Family");
    ops.push(SpaceOp::add_member(bo.id(), WRITER));
    ops.push(group::create_member(&bo.id(), "Bo", true));
    let (mut a, g) = Space::create_with(
        group::GROUP,
        &ana.log,
        &ana.device.space,
        &[ana.enc.public_key(), bo.enc.public_key()],
        ops,
        Some(1),
    )
    .unwrap();
    let logs = [ana.log.state(), bo.log.state()];
    a.set_identities(logs.iter().cloned());
    let open = || {
        let mut sp = Space::open_genesis(&g, &[&bo.enc], None).unwrap();
        sp.set_identities(logs.iter().cloned());
        sp
    };
    let (mut b, mut full) = (open(), open());
    let c = relationship::conversation(&a).unwrap();
    let rename = |sp: &mut Space, p: &Person, name: &str| {
        sp.write_entry(
            &p.log,
            &p.device.space,
            vec![group::rename(c, name)],
            Some(1),
        )
        .unwrap()
        .0
    };
    let mut rng = Rng(13);
    rename(&mut a, &ana, "Family, by Ana");
    deliver(&mut rng, &a, &mut b, &bo.enc);
    rename(&mut b, &bo, "Family, by Bo");
    for i in 0..10 {
        bo.says(&mut b, &format!("hello {i}"));
    }
    deliver(&mut rng, &b, &mut a, &ana.enc);
    ana.says(&mut a, "hello from Ana");
    // Ana takes one of Bo's messages down, before the checkpoint
    let said: Vec<NodeId> = {
        let all = relationship::messages(&a).into_iter();
        let his = all.filter(|m| m.author == bo.id());
        his.map(|m| m.id).collect()
    };
    let ops = |sp: &mut Space, op: SpaceOp| {
        sp.write(&ana.log, &ana.device.space, vec![op], Some(1))
            .unwrap();
    };
    ops(&mut a, SpaceOp::delete(said[0]));
    deliver(&mut rng, &a, &mut b, &bo.enc);
    follow(&b, &mut full, &bo.enc);
    let down = |sp: &Space| -> Vec<NodeId> {
        let all = relationship::messages(sp).into_iter();
        all.filter(|m| m.taken_down).map(|m| m.id).collect()
    };
    assert_eq!(down(&b), said[..1]);
    assert_eq!(group::name(&b), "Family, by Ana");
    let (cp, _, _) = b
        .write_checkpoint(&bo.log, &bo.device.space, Some(1))
        .unwrap();
    let (frontier, _) = b.checkpoint_in(&cp).unwrap();
    b.go_light(&frontier, Some(cp)).unwrap();
    follow(&b, &mut full, &bo.enc);
    agree(&b, &full, "a group, light");
    assert_eq!(group::name(&b), "Family, by Ana");
    // after the checkpoint: Bo's word still does not count, Ana's does
    rename(&mut b, &bo, "Bo's again");
    follow(&b, &mut full, &bo.enc);
    agree(&b, &full, "Bo renames");
    assert_eq!(group::name(&b), "Family, by Ana");
    deliver(&mut rng, &b, &mut a, &ana.enc);
    rename(&mut a, &ana, "Ana's again");
    // and once Ana makes Bo an admin, his does
    a.write(
        &ana.log,
        &ana.device.space,
        vec![SpaceOp::add_member(bo.id(), group::ADMIN)],
        Some(1),
    )
    .unwrap();
    deliver(&mut rng, &a, &mut b, &bo.enc);
    follow(&b, &mut full, &bo.enc);
    agree(&b, &full, "Ana renames, and makes Bo an admin");
    assert_eq!(group::name(&b), "Ana's again");
    rename(&mut b, &bo, "Bo's, as an admin");
    follow(&b, &mut full, &bo.enc);
    agree(&b, &full, "Bo renames as an admin");
    assert_eq!(group::name(&b), "Bo's, as an admin");
    // what the owner takes down and puts back after the checkpoint counts
    // alike (D335)
    assert_eq!(down(&b), said[..1]);
    ops(&mut a, SpaceOp::restore(said[0]));
    ops(&mut a, SpaceOp::delete(said[1]));
    deliver(&mut rng, &a, &mut b, &bo.enc);
    follow(&b, &mut full, &bo.enc);
    agree(&b, &full, "Ana puts one back and takes one down");
    assert_eq!(down(&b), said[1..2]);
    assert_eq!(b.light().unwrap().stale, None);
}
