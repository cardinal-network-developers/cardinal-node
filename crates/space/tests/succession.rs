//! Succession across two spaces (`spaces.md#succession`): the state at a
//! cut, a successor that starts from it, whether a member follows, and what
//! it posts again there.

use std::collections::HashMap;

use cardinal_crypto::{HybridKeyPair, RecoveryPhrase};
use cardinal_encoding::{Record, Value};
use cardinal_identity::{Created, DeviceKeys, EntryId, IdentityLog};
use cardinal_space::entry::Succession;
use cardinal_space::files::created_node as created;
use cardinal_space::group::{self, ADMIN, OWNER, WRITER};
use cardinal_space::relationship;
use cardinal_space::succession::{self, Verdict};
use cardinal_space::{EpochKey, Node, NodeId, NodeKind, SealedEntry, Space, SpaceOp, State, ROOT};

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

    fn add_phone(&mut self, phone: &DeviceKeys) {
        let asks = phone
            .request(&self.log.id(), cardinal_identity::Power::Device)
            .unwrap();
        let mine = &self.device.signing;
        self.log.add_key(mine, &asks, Some(&self.enc)).unwrap();
        self.log.list_space_key(phone).unwrap();
    }

    fn remove(&mut self, phone: &DeviceKeys) {
        let (mine, key) = (&self.device.signing, phone.key());
        self.log.remove_key(mine, &key).unwrap();
    }

    fn says(&self, sp: &mut Space, text: &str) -> EntryId {
        let c = relationship::conversation(sp).unwrap();
        let op = relationship::create_message(c, text);
        let (id, _) = sp
            .write_entry(&self.log, &self.device.space, vec![op], Some(1))
            .unwrap();
        id
    }
}

fn said(sp: &Space) -> Vec<String> {
    relationship::messages(sp)
        .into_iter()
        .map(|m| m.text)
        .collect()
}

/// Everything `from` holds that `to` does not, in an order that puts
/// children before parents.
fn sync(from: &Space, to: &mut Space, keys: &HybridKeyPair) {
    let mut ids: Vec<_> = from.dag().log_order().to_vec();
    ids.reverse();
    for id in ids {
        if !to.dag().contains(&id) {
            to.receive(from.sealed(&id).unwrap().clone(), &[keys])
                .unwrap();
        }
    }
}

struct Three {
    ana: Person,
    bo: Person,
    cy: Person,
    /// Each one's copy of the group.
    spaces: [Space; 3],
}

/// Ana's group of three, where each has said hello.
fn three() -> Three {
    three_for(false)
}

/// [`three`], and with `for_call` a group made for a call.
fn three_for(for_call: bool) -> Three {
    let (ana, bo, cy) = (person(1), person(2), person(3));
    let mut ops = group::genesis_ops_for(ana.id(), "Family", for_call);
    ops.push(SpaceOp::add_member(bo.id(), WRITER));
    ops.push(SpaceOp::add_member(cy.id(), WRITER));
    ops.push(group::create_member(&bo.id(), "Bo", true));
    ops.push(group::create_member(&cy.id(), "Cy", true));
    let (mut a, g) = Space::create_with(
        group::GROUP,
        &ana.log,
        &ana.device.space,
        &[
            ana.enc.public_key(),
            bo.enc.public_key(),
            cy.enc.public_key(),
        ],
        ops,
        Some(1),
    )
    .unwrap();
    let logs = [ana.log.state(), bo.log.state(), cy.log.state()];
    let open = |p: &Person| {
        let mut sp = Space::open_genesis(&g, &[&p.enc], None).unwrap();
        sp.set_identities(logs.iter().cloned());
        sp
    };
    let (mut b, mut c) = (open(&bo), open(&cy));
    a.set_identities(logs.iter().cloned());
    ana.says(&mut a, "hello from ana");
    sync(&a, &mut b, &bo.enc);
    bo.says(&mut b, "hello from bo");
    sync(&b, &mut c, &cy.enc);
    cy.says(&mut c, "hello from cy");
    sync(&c, &mut a, &ana.enc);
    sync(&c, &mut b, &bo.enc);
    Three {
        ana,
        bo,
        cy,
        spaces: [a, b, c],
    }
}

/// The logs a test knows, by identity.
fn logs<'a>(people: &[&'a Person]) -> HashMap<[u8; 32], &'a IdentityLog> {
    people.iter().map(|p| (p.id(), &p.log)).collect()
}

/// Ana succeeds her copy of the group with one naming `named`, from the
/// heads she holds. Returns the successor, its sealed genesis, and the
/// state at the cut.
fn succeed(
    t: &mut Three,
    named: &[([u8; 32], u64)],
    keys: &[&cardinal_crypto::HybridPublicKey],
) -> (Space, SealedEntry, State) {
    succeed_as(t, named, keys, true)
}

/// [`succeed`]; without `reassert`, as software from before that sets
/// nothing again in the genesis, or before field 3 was known.
fn succeed_as(
    t: &mut Three,
    named: &[([u8; 32], u64)],
    keys: &[&cardinal_crypto::HybridPublicKey],
    reassert: bool,
) -> (Space, SealedEntry, State) {
    let all = logs(&[&t.ana, &t.bo, &t.cy]);
    let a = &mut t.spaces[0];
    let cut = a.heads();
    let pinned = succession::judged_with(a, &cut, |w| all.get(w).copied());
    let states = succession::pinned_states(&pinned, |w| all.get(w).copied()).unwrap();
    let ids: Vec<[u8; 32]> = named.iter().map(|(w, _)| *w).collect();
    let at_cut = a.state_at(&cut, states, &ids).unwrap();
    let from = Succession {
        succeeds: Some(a.id()),
        // a blob reference in the node; here the canonical state stands in
        initial_state: Some(Record::new().with(1, at_cut.root_hash())),
        cut: cut.clone(),
        judged_with: pinned,
        ..Succession::default()
    };
    let mut ops: Vec<SpaceOp> = named
        .iter()
        .map(|(w, r)| SpaceOp::add_member(*w, *r))
        .collect();
    // The owner sets again, in the genesis, what only an admin's say counts
    // on: carried, it counts for nothing.
    if reassert {
        ops.extend(group::reassert_ops(a, &at_cut));
    }
    let (mut s, g) = Space::create_successor(
        group::GROUP,
        &from,
        EpochKey::generate(),
        State::from_canonical(group::GROUP, &at_cut.canonical()).unwrap(),
        &t.ana.log,
        &t.ana.device.space,
        keys,
        ops,
        Some(2),
    )
    .unwrap();
    let left: Vec<[u8; 32]> = a
        .validity()
        .identities()
        .into_iter()
        .filter(|w| !ids.contains(w))
        .collect();
    a.write(
        &t.ana.log,
        &t.ana.device.space,
        vec![SpaceOp::succeed_naming(s.id(), &left, [0; 32])],
        Some(3),
    )
    .unwrap();
    s.set_identities([t.ana.log.state(), t.bo.log.state(), t.cy.log.state()]);
    (s, g, at_cut)
}

#[test]
fn a_canonical_state_read_back_is_the_same_state() {
    let t = three();
    let a = &t.spaces[0];
    let canonical = a.state().canonical();
    let back = State::from_canonical(group::GROUP, &canonical).unwrap();
    assert_eq!(back.canonical(), canonical);
    assert_eq!(back.len(), a.state().len());
    assert!(a.state().nodes().all(|n| back.is_carried(&n.id)));
    assert!(State::from_canonical(group::GROUP, &Record::new().with(0, 12u32)).is_err());
}

#[test]
fn removing_someone_carries_the_group_and_leaves_them_out() {
    let mut t = three();
    let named = [(t.ana.id(), OWNER), (t.bo.id(), WRITER)];
    let keys = [
        t.ana.enc.public_key().clone(),
        t.bo.enc.public_key().clone(),
    ];
    let refs: Vec<_> = keys.iter().collect();
    let (s, g, at_cut) = succeed(&mut t, &named, &refs);
    let [a, b, c] = &mut t.spaces;
    assert!(a.ended());
    assert_eq!(a.successor(), Some(s.id()));
    // The successor starts where the group was: the conversation, the
    // names, every message, and in the order they were written.
    assert_eq!(group::name(&s), "Family");
    assert_eq!(
        said(&s),
        ["hello from ana", "hello from bo", "hello from cy"]
    );
    assert_eq!(s.initial_state().unwrap().canonical(), at_cut.canonical());
    assert_eq!(s.owner(), Some(t.ana.id()));
    assert_eq!(s.role_of(&t.cy.id()), None);
    // Cy's reach node is not carried: nobody there could empty it.
    assert!(s
        .state()
        .reach_nodes()
        .all(|(n, _)| *n != cardinal_space::reach_node_id(&t.cy.id())));

    // Bo learns of the end, and follows: his own state at the cut is the
    // successor's.
    sync(a, b, &t.bo.enc);
    assert!(b.ended());
    let mine = Space::open_genesis(&g, &[&t.bo.enc], None).unwrap();
    assert_eq!(
        succession::verdict(b, &mine, &t.bo.id(), false),
        Verdict::Follow
    );
    let all = logs(&[&t.ana, &t.bo, &t.cy]);
    let from = mine.succession().unwrap().clone();
    let states = succession::pinned_states(&from.judged_with, |w| all.get(w).copied()).unwrap();
    let ids: Vec<[u8; 32]> = named.iter().map(|(w, _)| *w).collect();
    let his = b.state_at(&from.cut, states, &ids).unwrap();
    assert_eq!(his.canonical(), at_cut.canonical());
    // Cy opens no wrap of it: left out.
    sync(a, c, &t.cy.enc);
    assert!(c.ended());
    assert!(Space::open_genesis(&g, &[&t.cy.enc], None).is_err());
    assert_eq!(
        succession::verdict(c, &mine, &t.cy.id(), false),
        Verdict::LeftOut
    );
    // nor does anything but a witness get written there any more
    let tried = c.write(&t.cy.log, &t.cy.device.space, vec![], Some(9));
    assert!(tried.is_ok());
    let c_id = relationship::conversation(c).unwrap();
    let op = relationship::create_message(c_id, "still here?");
    assert!(c
        .write(&t.cy.log, &t.cy.device.space, vec![op], Some(9))
        .is_err());
}

#[test]
fn a_successor_by_someone_else_or_naming_another_space_is_not_followed() {
    let mut t = three();
    let named = [(t.ana.id(), OWNER), (t.bo.id(), ADMIN)];
    let keys = [
        t.ana.enc.public_key().clone(),
        t.bo.enc.public_key().clone(),
    ];
    let refs: Vec<_> = keys.iter().collect();
    let (s, _, _) = succeed(&mut t, &named, &refs);
    let [a, b, _] = &mut t.spaces;
    sync(a, b, &t.bo.enc);
    // a frozen owner's is shown as one handed on
    assert_eq!(
        succession::verdict(b, &s, &t.bo.id(), true),
        Verdict::FrozenOwner
    );
    // the space it names is another
    let other = Space::create(
        group::GROUP,
        &t.ana.log,
        &t.ana.device.space,
        &[t.bo.enc.public_key()],
        None,
    )
    .unwrap()
    .0;
    assert!(matches!(
        succession::verdict(b, &other, &t.bo.id(), false),
        Verdict::NotWhatItSays(_)
    ));
}

#[test]
fn what_the_cut_left_behind_is_sent_again_as_new_work() {
    let mut t = three();
    // Bo, an admin, writes, and edits the group's name, before he hears of
    // the end.
    let up = vec![SpaceOp::add_member(t.bo.id(), ADMIN)];
    write_as(&mut t, 0, up);
    let (bo_said, bo_named) = {
        let b = &mut t.spaces[1];
        let said = t.bo.says(b, "written before he heard");
        let c = relationship::conversation(b).unwrap();
        let (named, _) = b
            .write_entry(
                &t.bo.log,
                &t.bo.device.space,
                vec![group::rename(c, "Family!")],
                Some(4),
            )
            .unwrap();
        (said, named)
    };
    // Ana renames the group too, and then succeeds it, without Bo's.
    {
        let a = &mut t.spaces[0];
        let c = relationship::conversation(a).unwrap();
        a.write(
            &t.ana.log,
            &t.ana.device.space,
            vec![group::rename(c, "The family")],
            Some(4),
        )
        .unwrap();
    }
    let named = [(t.ana.id(), OWNER), (t.bo.id(), ADMIN), (t.cy.id(), WRITER)];
    let keys = [
        t.ana.enc.public_key().clone(),
        t.bo.enc.public_key().clone(),
        t.cy.enc.public_key().clone(),
    ];
    let refs: Vec<_> = keys.iter().collect();
    let (mut s, _, _) = succeed(&mut t, &named, &refs);
    let [a, b, _] = &mut t.spaces;
    sync(a, b, &t.bo.enc);
    assert!(said(&s).iter().all(|m| m != "written before he heard"));
    // Nothing is posted again on its own (D106): Bo's work stays in the
    // old space, valid there. He sends it again when he says so, as new
    // entries written now.
    let ops = succession::send_again(b, &bo_said, &s).expect("a message");
    assert!(ops.iter().all(|op| !op.record().contains(5)), "no field 5");
    s.write(&t.bo.log, &t.bo.device.space, ops, Some(5))
        .unwrap();
    assert!(said(&s).iter().any(|m| m == "written before he heard"));
    // His rename is written now: plain, never beside, and it replaces
    // what is there as any rename he writes there does.
    let ops = succession::send_again(b, &bo_named, &s).expect("a rename");
    assert!(ops.iter().all(|op| op.record().get(4).is_none()));
    s.write(&t.bo.log, &t.bo.device.space, ops, Some(6))
        .unwrap();
    let c = relationship::conversation(&s).unwrap();
    assert!(!s.state().node(&c).unwrap().in_conflict(1));
    // The message sent again is a new node: the old id names nothing
    // there.
    let old = relationship::messages(b);
    let was = old
        .iter()
        .find(|m| m.text == "written before he heard")
        .unwrap();
    assert_eq!(s.state().now_called(&was.id), None);
}

/// What is sent again is what its author left there: a message as they last
/// put it, and not one they deleted since. What put it right, or deleted
/// it, has nothing of its own to send.
#[test]
fn what_is_sent_again_is_as_its_author_left_it() {
    use succession::Again;
    let mut t = three();
    let mut wrote = Vec::new();
    {
        let b = &mut t.spaces[1];
        for (text, then) in [
            ("meet at tree", Some("meet at three")),
            ("never mind", None),
        ] {
            t.bo.says(b, text);
            let all = relationship::messages(b);
            let id = all.iter().find(|m| m.text == text).unwrap().id;
            let op = match then {
                Some(now) => relationship::edit_message(id, now),
                None => SpaceOp::delete(id),
            };
            wrote.push(b.state().node(&id).unwrap().created_in);
            wrote.push(put(b, &t.bo, vec![op]));
        }
    }
    let named = [(t.ana.id(), OWNER), (t.bo.id(), WRITER)];
    let keys = [
        t.ana.enc.public_key().clone(),
        t.bo.enc.public_key().clone(),
    ];
    let refs: Vec<_> = keys.iter().collect();
    let (mut s, _, _) = succeed(&mut t, &named, &refs);
    let b = &t.spaces[1];
    let goes = |x: &EntryId, s: &Space| succession::again(b, b.state(), x, s);
    let Again::Ops(ops) = goes(&wrote[0], &s) else {
        panic!("the message");
    };
    for x in &wrote[1..] {
        assert_eq!(goes(x, &s), Again::Nothing);
    }
    s.write(&t.bo.log, &t.bo.device.space, ops, Some(5))
        .unwrap();
    let there = said(&s);
    assert!(there.contains(&"meet at three".to_owned()), "{there:?}");
    assert!(!there.contains(&"meet at tree".to_owned()), "{there:?}");
}

#[test]
fn a_delete_of_a_carried_node_yields_to_work_beside_it() {
    let mut t = three();
    let named = [(t.ana.id(), OWNER), (t.bo.id(), WRITER)];
    let keys = [
        t.ana.enc.public_key().clone(),
        t.bo.enc.public_key().clone(),
    ];
    let refs: Vec<_> = keys.iter().collect();
    let (mut s, g, at_cut) = succeed(&mut t, &named, &refs);
    let mut theirs = Space::open_genesis(&g, &[&t.bo.enc], None).unwrap();
    theirs.set_initial_state(State::from_canonical(group::GROUP, &at_cut.canonical()).unwrap());
    theirs.set_identities([t.ana.log.state(), t.bo.log.state(), t.cy.log.state()]);
    assert_eq!(said(&theirs), said(&s));
    // Ana deletes the conversation the successor carried, while Bo writes
    // in it, neither having seen the other.
    let c = relationship::conversation(&s).unwrap();
    s.write(
        &t.ana.log,
        &t.ana.device.space,
        vec![SpaceOp::delete(c)],
        Some(5),
    )
    .unwrap();
    t.bo.says(&mut theirs, "still talking");
    sync(&s, &mut theirs, &t.bo.enc);
    sync(&theirs, &mut s, &t.ana.enc);
    for sp in [&s, &theirs] {
        let n = sp.state().node(&c).unwrap();
        assert!(!n.deleted && n.delete_conflict, "{n:?}");
        assert!(said(sp).contains(&"still talking".to_owned()));
        // and the old messages, untouched, went with the delete
        assert!(!said(sp).contains(&"hello from cy".to_owned()));
    }
    assert_eq!(s.state().canonical(), theirs.state().canonical());
}

#[test]
fn what_a_writer_set_where_only_an_admin_counts_does_not_count_after() {
    let mut t = three();
    // Bo, a writer, renames the group and himself; neither counts.
    {
        let b = &mut t.spaces[1];
        let c = relationship::conversation(b).unwrap();
        let me = group::members(b)
            .into_iter()
            .find(|m| m.identity == t.bo.id())
            .unwrap()
            .node
            .unwrap();
        b.write(
            &t.bo.log,
            &t.bo.device.space,
            vec![
                group::rename(c, "Bo's club"),
                group::set_member_name(me, "Boss"),
            ],
            Some(4),
        )
        .unwrap();
    }
    {
        let [a, b, _] = &mut t.spaces;
        sync(b, a, &t.ana.enc);
    }
    let name_of = |sp: &Space, who: [u8; 32]| {
        group::members(sp)
            .into_iter()
            .find(|m| m.identity == who)
            .and_then(|m| m.name)
    };
    let was_name = group::name(&t.spaces[0]);
    let was_bo = name_of(&t.spaces[0], t.bo.id());
    // Ignored, not blanked: what Ana said stands.
    assert_eq!(was_name, "Family");
    assert_eq!(was_bo.as_deref(), Some("Bo"));
    let named = [(t.ana.id(), OWNER), (t.bo.id(), WRITER)];
    let keys = [
        t.ana.enc.public_key().clone(),
        t.bo.enc.public_key().clone(),
    ];
    let refs: Vec<_> = keys.iter().collect();
    let (s, g, at_cut) = succeed(&mut t, &named, &refs);
    // Carried, his values are there; what stands is what Ana's group said.
    assert_eq!(group::name(&s), was_name);
    assert_eq!(name_of(&s, t.bo.id()), was_bo);
    // and with the genesis alone, which sets them again, there is no gap:
    // the names Ana's group gave, never Bo's (`profiles.md#group`)
    assert_eq!(s.dag().len(), 1, "the genesis alone");
    let mut bare = Space::open_genesis(&g, &[&t.bo.enc], None).unwrap();
    bare.set_initial_state(State::from_canonical(group::GROUP, &at_cut.canonical()).unwrap());
    bare.set_identities([t.ana.log.state(), t.bo.log.state()]);
    assert_eq!(group::name(&bare), was_name);
    assert_eq!(name_of(&bare, t.bo.id()), was_bo);
}

/// `profiles.md#group`: only an admin's or the owner's `set` on the
/// group's settings and its member nodes counts, and others are ignored.
/// One a writer wrote over the owner's, knowing it, leaves the owner's
/// standing, on both sides; what the owner sets after counts; and of what
/// the owner set on two branches, one of them written over, the last by
/// entry, as if nobody else had written.
#[test]
fn a_writers_set_leaves_the_admins_value_standing() {
    let mut t = three();
    let c = relationship::conversation(&t.spaces[0]).unwrap();
    let node_of = |sp: &Space, who: [u8; 32]| {
        let all = group::members(sp);
        all.into_iter().find(|m| m.identity == who).unwrap()
    };
    let bo = node_of(&t.spaces[0], t.bo.id()).node.unwrap();
    let write = |sp: &mut Space, p: &Person, ops: Vec<SpaceOp>| {
        sp.write(&p.log, &p.device.space, ops, Some(5)).unwrap();
    };
    // Bo sets, clears, and sets again what he saw; and Ana's member node's identity.
    for ops in [
        vec![group::rename(c, "Bo's club")],
        vec![
            SpaceOp::set(c, 1, None),
            group::set_introductions(c, false),
            SpaceOp::set(bo, 1, None),
            group::set_member_name(bo, "Boss"),
        ],
    ] {
        write(&mut t.spaces[1], &t.bo, ops);
    }
    let [a, b, _] = &mut t.spaces;
    sync(b, a, &t.ana.enc);
    for sp in [&*a, &*b] {
        assert_eq!(group::name(sp), "Family");
        assert!(group::introductions(sp));
        let m = node_of(sp, t.bo.id());
        assert_eq!((m.name.as_deref(), m.node), (Some("Bo"), Some(bo)));
    }
    // Ana renames it on two branches; Bo writes over one of them.
    let mut other = Space::open_genesis(a.sealed(&a.id()).unwrap(), &[&t.ana.enc], None).unwrap();
    other.set_identities([t.ana.log.state(), t.bo.log.state(), t.cy.log.state()]);
    sync(a, &mut other, &t.ana.enc);
    write(a, &t.ana, vec![group::rename(c, "Family one")]);
    write(&mut other, &t.ana, vec![group::rename(c, "Family two")]);
    let both = {
        let mut seen =
            Space::open_genesis(a.sealed(&a.id()).unwrap(), &[&t.ana.enc], None).unwrap();
        seen.set_identities([t.ana.log.state(), t.bo.log.state(), t.cy.log.state()]);
        sync(a, &mut seen, &t.ana.enc);
        sync(&other, &mut seen, &t.ana.enc);
        group::name(&seen)
    };
    sync(a, b, &t.bo.enc);
    write(b, &t.bo, vec![group::rename(c, "mine")]);
    sync(&other, b, &t.bo.enc);
    assert_eq!(group::name(b), both);
    sync(b, a, &t.ana.enc);
    assert_eq!(group::name(a), both);
    // What she says after both stands.
    write(a, &t.ana, vec![group::rename(c, "The family")]);
    assert_eq!(group::name(a), "The family");
}

/// The state held, worked out again as it was judged, and by the
/// definition: the same.
fn settled(sp: &Space) -> Record {
    let valid = &sp.validity().valid;
    let initial = sp.initial_state();
    let counts = |x: &EntryId| sp.judge().admin_at(sp.dag(), x);
    let again = State::compute_from(sp.profile(), initial, sp.dag(), valid, &counts).canonical();
    let plain = State::compute_by_definition(sp.profile(), initial, sp.dag(), valid).canonical();
    assert_eq!(again, plain, "as the definition has it");
    assert_eq!(sp.state().canonical(), again, "as it came");
    again
}

fn member_node(sp: &Space, who: [u8; 32]) -> NodeId {
    let mut all = group::members(sp).into_iter();
    all.find(|m| m.identity == who).unwrap().node.unwrap()
}

fn node_of(sp: &Space, id: &NodeId) -> Node {
    sp.state().node(id).unwrap().clone()
}

fn folder(name: &str, under: NodeId) -> SpaceOp {
    SpaceOp::create(NodeKind::Uint(200), under, name, Record::new())
}

fn beside(op: SpaceOp) -> SpaceOp {
    let key = match op.body() {
        cardinal_space::SpaceOpBody::Set { .. } => 4,
        _ => 2,
    };
    SpaceOp::from_record(op.record().clone().with(key, true))
}

/// Writes as `p` in `sp` alone.
fn put(sp: &mut Space, p: &Person, ops: Vec<SpaceOp>) -> EntryId {
    let wrote = sp.write_entry(&p.log, &p.device.space, ops, Some(4));
    wrote.unwrap().0
}

/// Two of the copies at once, to give one what the other holds.
fn pair_of(spaces: &mut [Space], from: usize, to: usize) -> [&mut Space; 2] {
    let (l, r) = spaces.split_at_mut(from.max(to));
    if from < to {
        [&mut l[from], &mut r[0]]
    } else {
        [&mut r[0], &mut l[to]]
    }
}

/// Every copy given what the others hold; they come out alike.
fn all_synced(t: &mut Three) -> Record {
    for (i, j) in [(0, 1), (1, 2), (2, 0), (0, 1), (1, 0)] {
        let encs = [&t.ana.enc, &t.bo.enc, &t.cy.enc];
        let [from, to] = pair_of(&mut t.spaces, i, j);
        sync(from, to, encs[j]);
    }
    let one = settled(&t.spaces[0]);
    assert_eq!(one, settled(&t.spaces[1]));
    assert_eq!(one, settled(&t.spaces[2]));
    one
}

/// D101: a writer's `set`, `delete` or `restore` of a member node or of the
/// conversation node does nothing, beside or not; the rest of its entry
/// stands, and what an admin says counts.
#[test]
fn a_writers_word_on_a_groups_settings_does_nothing() {
    let mut t = three();
    let c = relationship::conversation(&t.spaces[0]).unwrap();
    let cy = member_node(&t.spaces[0], t.cy.id());
    let before = said(&t.spaces[0]);
    let was = [c, cy].map(|n| node_of(&t.spaces[0], &n));
    let mut wrote = 0;
    for node in [c, cy] {
        let set = || group::rename(node, "Bo's");
        for op in [
            SpaceOp::delete(node),
            beside(SpaceOp::delete(node)),
            set(),
            beside(set()),
            SpaceOp::set(node, 1, None),
            SpaceOp::restore(node),
        ] {
            let m = relationship::create_message(c, "in the same entry");
            put(&mut t.spaces[1], &t.bo, vec![op, m]);
            wrote += 1;
        }
    }
    all_synced(&mut t);
    let [a, ..] = &mut t.spaces;
    assert_eq!([c, cy].map(|n| node_of(a, &n)), was);
    assert_eq!(said(a).len(), before.len() + wrote);
    assert!(a.state().conflicts().is_empty());
    // The owner's counts, and Bo does not undo it.
    put(a, &t.ana, vec![SpaceOp::delete(cy), SpaceOp::delete(c)]);
    all_synced(&mut t);
    let back = vec![SpaceOp::restore(cy), SpaceOp::restore(c)];
    put(&mut t.spaces[1], &t.bo, back.clone());
    all_synced(&mut t);
    for n in [c, cy] {
        assert!(node_of(&t.spaces[1], &n).deleted);
    }
    assert_eq!(relationship::conversation(&t.spaces[1]), None);
    put(&mut t.spaces[0], &t.ana, back);
    all_synced(&mut t);
    assert_eq!(relationship::conversation(&t.spaces[1]), Some(c));
    assert_eq!(said(&t.spaces[1]).len(), before.len() + wrote);
}

/// D101: a member node is found by its kind, wherever it is, and a delete
/// of a folder, by whoever, takes none.
#[test]
fn a_member_node_in_a_folder_is_still_one() {
    let mut t = three();
    let cy = member_node(&t.spaces[0], t.cy.id());
    let [_, b, _] = &mut t.spaces;
    let e = put(b, &t.bo, vec![folder("top", ROOT)]);
    let top = created(&e, 0);
    let e = put(b, &t.bo, vec![folder("in", top), SpaceOp::mv(cy, top, "x")]);
    let inner = created(&e, 0);
    put(b, &t.bo, vec![SpaceOp::mv(cy, inner, "member")]);
    all_synced(&mut t);
    let who = t.cy.id();
    let listed = |sp: &Space| {
        let all = group::members(sp).into_iter();
        let m = all.filter(|m| m.identity == who).map(|m| m.node);
        m.collect::<Vec<_>>()
    };
    assert_eq!(listed(&t.spaces[0]), [Some(cy)]);
    // deleted by Bo, knowing; restored and deleted again by the owner
    put(&mut t.spaces[1], &t.bo, vec![SpaceOp::delete(top)]);
    all_synced(&mut t);
    let gone = |sp: &Space| node_of(sp, &top).deleted && node_of(sp, &inner).deleted;
    let stays = |sp: &Space| {
        let n = node_of(sp, &cy);
        !n.deleted && !n.delete_conflict && sp.state().is_visible(&cy)
    };
    assert!(gone(&t.spaces[0]) && stays(&t.spaces[0]));
    put(&mut t.spaces[0], &t.ana, vec![SpaceOp::restore(top)]);
    put(&mut t.spaces[0], &t.ana, vec![SpaceOp::delete(inner)]);
    put(&mut t.spaces[0], &t.ana, vec![SpaceOp::delete(top)]);
    all_synced(&mut t);
    assert!(gone(&t.spaces[0]) && stays(&t.spaces[0]));
    assert_eq!(listed(&t.spaces[0]), [Some(cy)]);
    // an admin sets it there, which touches no folder
    let name = group::set_member_name(cy, "Cyril");
    put(&mut t.spaces[0], &t.ana, vec![name]);
    all_synced(&mut t);
    assert!(gone(&t.spaces[1]));
    // and a successor without her still says who she was
    let named = [(t.ana.id(), OWNER), (t.bo.id(), WRITER)];
    let keys = [
        t.ana.enc.public_key().clone(),
        t.bo.enc.public_key().clone(),
    ];
    let refs: Vec<_> = keys.iter().collect();
    let (s, ..) = succeed(&mut t, &named, &refs);
    settled(&s);
    let out = group::taken_out(&s);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].name.as_deref(), Some("Cyril"));
}

/// D101: the conversation in a deleted folder keeps its messages and undoes
/// no delete of the folder, whatever is written in it meanwhile; and the
/// delete takes what else is there, as a carried state has it too.
#[test]
fn the_conversation_in_a_deleted_folder_goes_on() {
    let mut t = three();
    let c = relationship::conversation(&t.spaces[0]).unwrap();
    let e = put(
        &mut t.spaces[1],
        &t.bo,
        vec![
            folder("top", ROOT),
            folder("in", ROOT),
            folder("file", ROOT),
        ],
    );
    let [top, inner, file] = [0, 1, 2].map(|i| created(&e, i));
    put(
        &mut t.spaces[1],
        &t.bo,
        vec![
            SpaceOp::mv(inner, top, "in"),
            SpaceOp::mv(file, top, "file"),
            SpaceOp::mv(c, inner, "conversation"),
        ],
    );
    all_synced(&mut t);
    let before = said(&t.spaces[0]).len();
    put(&mut t.spaces[1], &t.bo, vec![SpaceOp::delete(top)]);
    // written not knowing: a message, the group's name, and a move of the
    // conversation
    t.cy.says(&mut t.spaces[2], "beside the delete");
    let mv = SpaceOp::mv(c, top, "conversation");
    put(&mut t.spaces[0], &t.ana, vec![group::rename(c, "Us"), mv]);
    all_synced(&mut t);
    t.bo.says(&mut t.spaces[1], "after it");
    all_synced(&mut t);
    for sp in &t.spaces {
        for n in [top, inner, file] {
            assert!(node_of(sp, &n).deleted && !node_of(sp, &n).delete_conflict);
        }
        assert_eq!(relationship::conversation(sp), Some(c));
        assert_eq!(said(sp).len(), before + 2);
        assert_eq!(group::name(sp), "Us");
        assert!(sp.state().is_visible(&c));
    }
    // A delete of the conversation takes the messages, and yields to one
    // written beside it.
    put(&mut t.spaces[0], &t.ana, vec![SpaceOp::delete(c)]);
    t.bo.says(&mut t.spaces[1], "and beside that");
    all_synced(&mut t);
    let n = node_of(&t.spaces[0], &c);
    assert!(!n.deleted && n.delete_conflict);
    assert_eq!(said(&t.spaces[0]), ["and beside that"]);
    put(&mut t.spaces[0], &t.ana, vec![SpaceOp::restore(c)]);
    all_synced(&mut t);
    assert_eq!(said(&t.spaces[0]).len(), before + 3);
    // A successor carries it where it is, under a deleted node.
    let named = [(t.ana.id(), OWNER), (t.bo.id(), WRITER)];
    let keys = [
        t.ana.enc.public_key().clone(),
        t.bo.enc.public_key().clone(),
    ];
    let refs: Vec<_> = keys.iter().collect();
    let (mut s, g, at_cut) = succeed(&mut t, &named, &refs);
    let mut theirs = Space::open_genesis(&g, &[&t.bo.enc], None).unwrap();
    // what Bo's device works out for itself is what it was given
    let all = logs(&[&t.ana, &t.bo, &t.cy]);
    let from = s.succession().unwrap().clone();
    let states = succession::pinned_states(&from.judged_with, |w| all.get(w).copied()).unwrap();
    let ids: Vec<[u8; 32]> = named.iter().map(|(w, _)| *w).collect();
    let mine = t.spaces[1].state_at(&from.cut, states, &ids).unwrap();
    assert_eq!(mine.root_hash(), at_cut.root_hash());
    theirs.set_initial_state(State::from_canonical(group::GROUP, &at_cut.canonical()).unwrap());
    theirs.set_identities([t.ana.log.state(), t.bo.log.state()]);
    assert_eq!(relationship::conversation(&s), Some(c));
    assert_eq!(said(&s).len(), before + 3);
    // The folder restored there and deleted again takes nothing of it, and
    // Bo's word counts for as little.
    for ops in [
        vec![SpaceOp::restore(top)],
        vec![SpaceOp::delete(c), group::rename(c, "Bo's")],
        vec![SpaceOp::delete(top)],
    ] {
        put(&mut theirs, &t.bo, ops);
    }
    t.ana.says(&mut s, "on and on");
    sync(&theirs, &mut s, &t.ana.enc);
    sync(&s, &mut theirs, &t.bo.enc);
    assert_eq!(settled(&s), settled(&theirs));
    assert!(node_of(&s, &top).deleted && !node_of(&s, &c).deleted);
    assert_eq!(said(&s).len(), before + 4);
    assert_eq!(group::name(&s), "Us");
}

/// D101: what does not count touches nothing, and nor does a move of one of
/// these, so an admin's delete written beside them takes effect.
#[test]
fn an_admins_delete_does_not_yield_to_a_writer() {
    let mut t = three();
    let cy = member_node(&t.spaces[0], t.cy.id());
    let c = relationship::conversation(&t.spaces[0]).unwrap();
    let e = put(&mut t.spaces[1], &t.bo, vec![folder("top", ROOT)]);
    let top = created(&e, 0);
    all_synced(&mut t);
    put(
        &mut t.spaces[0],
        &t.ana,
        vec![SpaceOp::delete(cy), SpaceOp::delete(c)],
    );
    for n in [cy, c] {
        for op in [
            SpaceOp::delete(n),
            SpaceOp::mv(n, top, "elsewhere"),
            SpaceOp::mv(n, ROOT, "back"),
            group::rename(n, "Bo's"),
            SpaceOp::restore(n),
        ] {
            put(&mut t.spaces[1], &t.bo, vec![op]);
        }
    }
    // nor does a move of one into a folder, or making one there, touch the
    // folder
    let new = SpaceOp::create(NodeKind::Uint(group::MEMBER), top, "m", Record::new());
    put(&mut t.spaces[0], &t.ana, vec![new]);
    put(&mut t.spaces[2], &t.cy, vec![SpaceOp::delete(top)]);
    all_synced(&mut t);
    for n in [cy, c, top] {
        let n = node_of(&t.spaces[0], &n);
        assert!(n.deleted && !n.delete_conflict);
    }
    // an admin's of theirs, written beside, does
    let mut t = three();
    let cy = member_node(&t.spaces[0], t.cy.id());
    let up = vec![SpaceOp::add_member(t.bo.id(), ADMIN)];
    put(&mut t.spaces[0], &t.ana, up);
    all_synced(&mut t);
    put(&mut t.spaces[0], &t.ana, vec![SpaceOp::delete(cy)]);
    let name = group::set_member_name(cy, "Cyril");
    put(&mut t.spaces[1], &t.bo, vec![name]);
    all_synced(&mut t);
    let n = node_of(&t.spaces[0], &cy);
    assert!(!n.deleted && n.delete_conflict);
}

/// D101: the word of an admin of the time counts. What Bo wrote before he
/// was made one, beside it, or in the entry that would raise him, never
/// counts, in whatever order it all comes; what he writes after it does.
#[test]
fn the_word_of_an_admin_of_the_time_counts() {
    let ops = |n: NodeId, name: &str| {
        vec![
            group::set_member_name(n, name),
            SpaceOp::delete(n),
            SpaceOp::restore(n),
        ]
    };
    // which of the three he may say decides what is there at the end
    for which in 0..3 {
        let mut t = three();
        let cy = member_node(&t.spaces[0], t.cy.id());
        let c = relationship::conversation(&t.spaces[0]).unwrap();
        if which == 2 {
            put(&mut t.spaces[0], &t.ana, vec![SpaceOp::delete(cy)]);
            all_synced(&mut t);
        }
        let held = t.spaces[0].dag().len();
        let op = |name: &str| ops(cy, name).swap_remove(which);
        put(&mut t.spaces[1], &t.bo, vec![op("before")]);
        let early = t.bo.says(&mut t.spaces[1], "early");
        let raise = SpaceOp::add_member(t.bo.id(), ADMIN);
        let up = {
            let [a, b, _] = &mut t.spaces;
            sync(b, a, &t.ana.enc);
            put(a, &t.ana, vec![raise.clone()])
        };
        // beside it, and in an entry of his own that would raise him, which
        // is not valid
        put(&mut t.spaces[1], &t.bo, vec![op("beside")]);
        all_synced(&mut t);
        let is = |sp: &Space| {
            let n = node_of(sp, &cy);
            (
                n.deleted,
                n.field(2).and_then(Value::as_text).map(String::from),
            )
        };
        let untouched = (which == 2, Some("Cy".to_owned()));
        assert_eq!(is(&t.spaces[0]), untouched);
        assert!(!t.spaces[0].judge().admin_at(t.spaces[0].dag(), &early));
        assert!(t.spaces[0].judge().admin_at(t.spaces[0].dag(), &up));
        // in every order, by a device that opens the group anew
        let check = |t: &Three, want: &dyn Fn(&Space)| {
            let a = &t.spaces[0];
            let order = a.dag().log_order();
            let (old, new) = order.split_at(order.len() - 4.min(order.len() - held));
            let one = settled(a);
            for perm in permutations(new.len()) {
                let mut sp =
                    Space::open_genesis(a.sealed(&a.id()).unwrap(), &[&t.cy.enc], None).unwrap();
                sp.set_identities([t.ana.log.state(), t.bo.log.state(), t.cy.log.state()]);
                let late = perm.iter().map(|i| &new[*i]);
                for id in old.iter().skip(1).chain(late) {
                    sp.receive(a.sealed(id).unwrap().clone(), &[&t.cy.enc])
                        .unwrap();
                }
                assert_eq!(settled(&sp), one);
                want(&sp);
            }
        };
        check(&t, &|sp| assert_eq!(is(sp), untouched));
        // after it, he says it again
        t.bo.says(&mut t.spaces[1], "now");
        put(&mut t.spaces[1], &t.bo, vec![op("after")]);
        all_synced(&mut t);
        let after = match which {
            0 => (false, Some("after".to_owned())),
            1 => (true, Some("Cy".to_owned())),
            _ => (false, Some("Cy".to_owned())),
        };
        check(&t, &|sp| assert_eq!(is(sp), after));
        // an admin, he cannot be unmade, and the conversation is his to name
        put(&mut t.spaces[1], &t.bo, vec![group::rename(c, "Ours")]);
        all_synced(&mut t);
        assert_eq!(group::name(&t.spaces[2]), "Ours");
    }
    // An entry of a writer's that makes them an admin is not valid, so its
    // word counts for nothing.
    let mut t = three();
    let cy = member_node(&t.spaces[0], t.cy.id());
    let own = vec![SpaceOp::add_member(t.bo.id(), ADMIN), SpaceOp::delete(cy)];
    put(&mut t.spaces[1], &t.bo, own);
    all_synced(&mut t);
    assert!(!node_of(&t.spaces[0], &cy).deleted);
}

fn permutations(n: usize) -> Vec<Vec<usize>> {
    if n == 0 {
        return vec![Vec::new()];
    }
    let mut out = Vec::new();
    for p in permutations(n - 1) {
        for at in 0..n {
            let mut q = p.clone();
            q.insert(at, n - 1);
            out.push(q);
        }
    }
    out
}

/// D101: a promotion that stops counting, with the key that signed it, takes
/// with it what rested on it, and gives it back when the key's word is kept.
#[test]
fn a_word_counts_for_as_long_as_the_promotion_it_rests_on() {
    let mut t = three();
    let cy = member_node(&t.spaces[0], t.cy.id());
    // Ana's phone makes Bo an admin, and her first device never builds on it
    let phone = cardinal_identity::DeviceKeys::generate();
    t.ana.add_phone(&phone);
    for sp in &mut t.spaces {
        sp.set_identity(t.ana.log.state());
    }
    let up = vec![SpaceOp::add_member(t.bo.id(), ADMIN)];
    let (up, _) = t.spaces[0]
        .write_entry(&t.ana.log, &phone.space, up, Some(6))
        .unwrap();
    let [a, b, _] = &mut t.spaces;
    sync(a, b, &t.bo.enc);
    let ops = vec![
        group::set_member_name(cy, "Cyril"),
        SpaceOp::set(cy, 3, Some(Value::from(false))),
    ];
    put(b, &t.bo, ops);
    let name = |sp: &Space| {
        let n = node_of(sp, &cy);
        n.field(2).and_then(Value::as_text).map(String::from)
    };
    all_synced(&mut t);
    assert_eq!(name(&t.spaces[2]).as_deref(), Some("Cyril"));
    t.ana.remove(&phone);
    for sp in &mut t.spaces {
        sp.set_identity(t.ana.log.state());
    }
    all_synced(&mut t);
    let sp = &t.spaces[2];
    assert!(!sp.validity().is_valid(&up));
    assert_eq!(name(sp).as_deref(), Some("Cy"));
    // Bo's own entry is a writer's, and stands
    let valid = sp.validity().valid.len();
    let keep = SpaceOp::keep(phone.space.public_key(), &[up]);
    let wrote = t.spaces[0].write_keeps(&t.ana.log, &t.ana.device.space, vec![keep], None);
    wrote.unwrap();
    all_synced(&mut t);
    assert!(t.spaces[2].validity().valid.len() > valid);
    assert_eq!(name(&t.spaces[2]).as_deref(), Some("Cyril"));
}

/// D101: a writer's `create` of one of these gives it no fields, and so no
/// author-owned mark, and no place under anyone.
#[test]
fn a_writers_create_gives_no_fields() {
    let mut t = three();
    let c = relationship::conversation(&t.spaces[0]).unwrap();
    let fields = Record::new().with(1, t.cy.id()).with(2, "Boss");
    let fields = fields.with(3, true).with(15, 1u64);
    let kinds = [group::MEMBER, relationship::CONVERSATION];
    let mut ops: Vec<SpaceOp> = kinds
        .iter()
        .map(|k| SpaceOp::create(NodeKind::Uint(*k), ROOT, "mine", fields.clone()))
        .collect();
    ops.push(relationship::create_message(c, "the rest stands"));
    ops.push(folder("plain", ROOT));
    let e = put(&mut t.spaces[1], &t.bo, ops);
    let nodes = [0, 1].map(|i| created(&e, i));
    all_synced(&mut t);
    let a = &t.spaces[0];
    for n in nodes {
        assert!(node_of(a, &n).fields.is_empty());
        assert_eq!(a.state().owner_of(&n), None);
    }
    assert!(said(a).contains(&"the rest stands".to_owned()));
    assert_ne!(member_node(a, t.cy.id()), nodes[0]);
    // the owner's does, and the owner may set what Bo made
    let op = group::set_member_name(nodes[0], "theirs");
    let made = put(
        &mut t.spaces[0],
        &t.ana,
        vec![
            SpaceOp::create(NodeKind::Uint(group::MEMBER), ROOT, "m", fields.clone()),
            op,
        ],
    );
    all_synced(&mut t);
    let a = &t.spaces[2];
    assert_eq!(node_of(a, &created(&made, 0)).fields.len(), 4);
    assert_eq!(a.state().owner_of(&created(&made, 0)), Some(t.ana.id()));
    assert_eq!(node_of(a, &nodes[0]).fields.len(), 1);
}

/// D92 beside D101: field 3 of the conversation is anyone's to set, so a
/// writer's still ends the mark of a group made for a call; field 3 of a
/// member node is not.
#[test]
fn a_writers_set_of_the_call_mark_counts() {
    let mut t = three_for(true);
    let c = relationship::conversation(&t.spaces[0]).unwrap();
    let cy = member_node(&t.spaces[0], t.cy.id());
    put(&mut t.spaces[1], &t.bo, vec![group::rename(c, "Bo's")]);
    put(
        &mut t.spaces[1],
        &t.bo,
        vec![group::set_member_introduce(cy, false)],
    );
    all_synced(&mut t);
    assert!(group::for_call(&t.spaces[0]));
    assert!(node_of(&t.spaces[0], &cy).field(3).is_none());
    put(&mut t.spaces[1], &t.bo, vec![group::keep_group(c)]);
    all_synced(&mut t);
    for sp in &t.spaces {
        assert!(!group::for_call(sp));
        assert_eq!(group::name(sp), "Family");
    }
    // and it touches the conversation, as a word that counts
    put(&mut t.spaces[0], &t.ana, vec![SpaceOp::delete(c)]);
    put(&mut t.spaces[1], &t.bo, vec![group::keep_group(c)]);
    all_synced(&mut t);
    let n = node_of(&t.spaces[0], &c);
    assert!(!n.deleted && n.delete_conflict);
}

/// A relationship of two, each with a copy.
fn two() -> (Person, Person, [Space; 2]) {
    let (ana, bo) = (person(1), person(2));
    let (mut a, g) = Space::create_with(
        cardinal_space::Profile::RELATIONSHIP,
        &ana.log,
        &ana.device.space,
        &[ana.enc.public_key(), bo.enc.public_key()],
        relationship::genesis_ops(ana.id(), bo.id()),
        Some(1),
    )
    .unwrap();
    let mut b = Space::open_genesis(&g, &[&bo.enc], None).unwrap();
    for sp in [&mut a, &mut b] {
        sp.set_identities([ana.log.state(), bo.log.state()]);
    }
    (ana, bo, [a, b])
}

/// D101: in a relationship the conversation has no place either, and either
/// member may set it or delete it.
#[test]
fn a_relationships_conversation_is_placeless_and_either_members() {
    let (ana, bo, [mut a, mut b]) = two();
    let c = relationship::conversation(&a).unwrap();
    ana.says(&mut a, "hello");
    sync(&a, &mut b, &bo.enc);
    let e = put(&mut b, &bo, vec![folder("top", ROOT)]);
    let top = created(&e, 0);
    put(&mut b, &bo, vec![SpaceOp::mv(c, top, "c")]);
    sync(&b, &mut a, &ana.enc);
    put(&mut a, &ana, vec![SpaceOp::delete(top)]);
    bo.says(&mut b, "beside");
    sync(&a, &mut b, &bo.enc);
    sync(&b, &mut a, &ana.enc);
    assert_eq!(settled(&a), settled(&b));
    let n = node_of(&a, &top);
    assert!(n.deleted && !n.delete_conflict);
    assert_eq!(said(&a), ["hello", "beside"]);
    // a delete of the conversation by either, beside a move of it by the
    // other, counts
    for who in [0, 1] {
        let (x, y) = match who {
            0 => (&mut a, &mut b),
            _ => (&mut b, &mut a),
        };
        let (p, q) = match who {
            0 => (&ana, &bo),
            _ => (&bo, &ana),
        };
        put(x, p, vec![SpaceOp::delete(c)]);
        put(y, q, vec![SpaceOp::mv(c, ROOT, "c")]);
        sync(x, y, &q.enc);
        sync(y, x, &p.enc);
        assert_eq!(settled(x), settled(y));
        let n = node_of(x, &c);
        assert!(n.deleted && !n.delete_conflict);
        assert_eq!(relationship::conversation(y), None);
        put(y, q, vec![SpaceOp::restore(c)]);
        sync(y, x, &p.enc);
        assert_eq!(said(x), ["hello", "beside"]);
        // and a `set` beside a delete touches it, whoever's
        put(x, p, vec![SpaceOp::delete(c)]);
        put(y, q, vec![SpaceOp::set(c, 1, Some(Value::from("x")))]);
        sync(x, y, &q.enc);
        sync(y, x, &p.enc);
        assert_eq!(settled(x), settled(y));
        let n = node_of(x, &c);
        assert!(!n.deleted && n.delete_conflict);
        put(y, q, vec![SpaceOp::restore(c)]);
        sync(y, x, &p.enc);
        assert_eq!(said(x), ["hello", "beside"]);
    }
}

/// Moves, folders, settings, deletes and restores by everyone, apart and
/// together, with promotions: the state as it came, worked out again and by
/// the definition is one state, in the group and in its successor, and what
/// the definition does not let a writer do nobody did.
#[test]
fn a_groups_settings_come_out_alike_however_they_come() {
    for seed in 1u64..60 {
        let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let mut roll = move |n: usize| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x % n as u64) as usize
        };
        let mut t = three();
        let c = relationship::conversation(&t.spaces[0]).unwrap();
        let settings = [
            c,
            member_node(&t.spaces[0], t.bo.id()),
            member_node(&t.spaces[0], t.cy.id()),
        ];
        let mut nodes = settings.to_vec();
        let mut raised = false;
        for step in 0..30 {
            let who = roll(3);
            let p = [&t.ana, &t.bo, &t.cy][who];
            let sp = &mut t.spaces[who];
            if who == 0 && step > 10 && !raised && roll(3) == 0 {
                raised = true;
                put(sp, p, vec![SpaceOp::add_member(t.bo.id(), ADMIN)]);
                continue;
            }
            let known: Vec<_> = nodes
                .iter()
                .filter(|n| sp.state().node(n).is_some())
                .copied()
                .collect();
            let (mut ops, mut made) = (Vec::new(), Vec::new());
            for _ in 0..1 + roll(3) {
                let n = known[roll(known.len())];
                let under = match roll(3) {
                    0 => ROOT,
                    _ => known[roll(known.len())],
                };
                let op = match roll(10) {
                    0 | 1 => folder("f", under),
                    2 => {
                        let kinds = [1, group::MEMBER, 2];
                        let fields = Record::new().with(2, "made");
                        SpaceOp::create(NodeKind::Uint(kinds[roll(3)]), under, "k", fields)
                    }
                    3 | 4 => SpaceOp::mv(n, under, "m"),
                    5 => SpaceOp::set(n, 1 + roll(3) as u64, Some(Value::from("set"))),
                    6 => beside(SpaceOp::set(n, 1, Some(Value::from("beside")))),
                    7 => SpaceOp::restore(n),
                    8 if roll(3) == 0 => beside(SpaceOp::delete(n)),
                    _ => SpaceOp::delete(n),
                };
                if matches!(op.body(), cardinal_space::SpaceOpBody::Create { .. }) {
                    made.push(ops.len());
                }
                ops.push(op);
            }
            let e = put(sp, p, ops);
            nodes.extend(made.into_iter().map(|i| created(&e, i)));
            if roll(3) == 0 {
                let (from, to) = (roll(3), roll(3));
                if from != to {
                    let keys = [&t.ana, &t.bo, &t.cy][to];
                    let [from, to] = pair_of(&mut t.spaces, from, to);
                    sync(from, to, &keys.enc);
                }
            }
            settled(&t.spaces[who]);
        }
        all_synced(&mut t);
        // whoever's word is there was an admin of the time, and what took
        // a setting was a delete of it
        let sp = &t.spaces[0];
        let admins = |e: &EntryId| sp.judge().admin_at(sp.dag(), e);
        let kinds = [1, group::MEMBER].map(NodeKind::Uint);
        for n in kinds.iter().flat_map(|k| sp.state().of_kind(k)) {
            for (key, vs) in &n.fields {
                let mark = n.kind == kinds[0] && *key == 3;
                assert!(mark || vs.iter().all(|v| admins(&v.entry)), "seed {seed}");
            }
            if let Some(e) = sp.state().deleted_in(n) {
                let named = sp.entry(&e).unwrap().ops().iter();
                let mut named = named.map(|op| op.body());
                assert!(admins(&e), "seed {seed}");
                assert!(named.any(|op| matches!(op,
                    cardinal_space::SpaceOpBody::Delete { node, .. } if *node == n.id)));
            }
        }
        // and the successor's start, which another device works out alike
        let named = [(t.ana.id(), OWNER), (t.bo.id(), WRITER)];
        let keys = [
            t.ana.enc.public_key().clone(),
            t.bo.enc.public_key().clone(),
        ];
        let refs: Vec<_> = keys.iter().collect();
        let (mut s, _, at_cut) = succeed(&mut t, &named, &refs);
        let all = logs(&[&t.ana, &t.bo, &t.cy]);
        let from = s.succession().unwrap().clone();
        let states = succession::pinned_states(&from.judged_with, |w| all.get(w).copied());
        let ids: Vec<[u8; 32]> = named.iter().map(|(w, _)| *w).collect();
        let theirs = t.spaces[2].state_at(&from.cut, states.unwrap(), &ids);
        assert_eq!(theirs.unwrap().canonical(), at_cut.canonical());
        settled(&s);
        for _ in 0..8 {
            let who = roll(2);
            let p = [&t.ana, &t.bo][who];
            let n = nodes[roll(nodes.len())];
            let op = match roll(4) {
                0 => SpaceOp::delete(n),
                1 => SpaceOp::restore(n),
                2 => SpaceOp::mv(n, nodes[roll(nodes.len())], "m"),
                _ => SpaceOp::set(n, 1, Some(Value::from("there"))),
            };
            put(&mut s, p, vec![op]);
            settled(&s);
        }
    }
}

/// [`a_groups_settings_come_out_alike_however_they_come`], in a
/// relationship, where any word counts and only the place means nothing.
#[test]
fn a_relationships_conversation_comes_out_alike_however_it_comes() {
    for seed in 1u64..60 {
        let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let mut roll = move |n: usize| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x % n as u64) as usize
        };
        let (ana, bo, mut spaces) = two();
        let mut nodes = vec![relationship::conversation(&spaces[0]).unwrap()];
        for _ in 0..30 {
            let who = roll(2);
            let p = [&ana, &bo][who];
            let sp = &mut spaces[who];
            let known: Vec<_> = nodes
                .iter()
                .filter(|n| sp.state().node(n).is_some())
                .copied()
                .collect();
            let n = known[roll(known.len())];
            let under = match roll(3) {
                0 => ROOT,
                _ => known[roll(known.len())],
            };
            let mut ops = vec![match roll(7) {
                0 | 1 => folder("f", under),
                2 => SpaceOp::create(NodeKind::Uint(1), under, "k", Record::new()),
                3 | 4 => SpaceOp::mv(n, under, "m"),
                5 => SpaceOp::restore(n),
                _ => SpaceOp::delete(n),
            }];
            let made = matches!(ops[0].body(), cardinal_space::SpaceOpBody::Create { .. });
            if roll(3) == 0 {
                ops.push(SpaceOp::delete(known[roll(known.len())]));
            }
            let e = put(sp, p, ops);
            if made {
                nodes.push(created(&e, 0));
            }
            if roll(3) == 0 {
                let [a, b] = &mut spaces;
                sync(a, b, &bo.enc);
            }
            settled(&spaces[who]);
        }
        let [a, b] = &mut spaces;
        sync(a, b, &bo.enc);
        sync(b, a, &ana.enc);
        assert_eq!(settled(a), settled(b), "seed {seed}");
    }
}

/// Whether a node record of a group's canonical state has a parent (a reach
/// node has none) and may have another: a conversation or member node is
/// refused anywhere but at the root (D356), tree or not.
fn may_be_placed(r: &Value) -> bool {
    let r = r.as_record().unwrap();
    let placeless = [relationship::CONVERSATION, group::MEMBER];
    r.get(3).is_some() && !r.uint(2).is_ok_and(|k| placeless.contains(&k))
}

#[test]
fn a_canonical_state_that_is_no_tree_is_refused() {
    let t = three();
    let canonical = t.spaces[0].state().canonical();
    // a node whose parent is nowhere in it
    let mut records: Vec<cardinal_encoding::Value> = canonical.list(1).unwrap().to_vec();
    let first = records.iter().position(may_be_placed).unwrap();
    let r = records[first]
        .as_record()
        .unwrap()
        .clone()
        .with(3, [9u8; 16]);
    records[first] = r.into();
    let broken = canonical
        .clone()
        .with(1, cardinal_encoding::Value::list(records));
    assert!(State::from_canonical(group::GROUP, &broken).is_err());
}

/// `state.md#canonical-state`: a device refuses a canonical state in which
/// a node is its own ancestor, whether its parent is itself or the loop
/// passes through another node, though every parent is a node the state
/// records. The same nodes under one another without a loop are read.
#[test]
fn a_canonical_state_in_which_a_node_is_its_own_ancestor_is_refused() {
    use cardinal_encoding::Value;
    let t = three();
    let canonical = t.spaces[0].state().canonical();
    assert!(State::from_canonical(group::GROUP, &canonical).is_ok());
    let records: Vec<Value> = canonical.list(1).unwrap().to_vec();
    let placed: Vec<usize> = (0..records.len())
        .filter(|&i| may_be_placed(&records[i]))
        .collect();
    assert!(placed.len() >= 2, "the state has nodes to place");
    let id = |k: usize| records[k].as_record().unwrap().bytes_n::<16>(1).unwrap();
    let parent = |k: usize| records[k].as_record().unwrap().bytes_n::<16>(3).unwrap();
    // Whether node `a` is above node `b`. Node ids are random, so which two
    // nodes come first in id order, and how they stand, changes run to run.
    let above = |a: usize, b: usize| {
        let mut up = parent(b);
        while up != ROOT {
            if up == id(a) {
                return true;
            }
            let k = records
                .iter()
                .position(|r| r.as_record().unwrap().bytes_n::<16>(1).ok() == Some(up))
                .unwrap();
            up = parent(k);
        }
        false
    };
    // Two nodes, j not under i, or this is no control.
    let (i, j) = placed
        .iter()
        .flat_map(|&i| placed.iter().map(move |&j| (i, j)))
        .find(|&(i, j)| i != j && !above(i, j))
        .expect("two nodes, one not under the other");
    let with_parents = |changes: &[(usize, [u8; 16])]| {
        let mut rs = records.clone();
        for (k, p) in changes {
            rs[*k] = rs[*k].as_record().unwrap().clone().with(3, *p).into();
        }
        canonical.clone().with(1, Value::list(rs))
    };
    // i under j: a tree still
    assert!(
        State::from_canonical(group::GROUP, &with_parents(&[(i, id(j))])).is_ok(),
        "a node under another is read"
    );
    // i under itself
    assert!(State::from_canonical(group::GROUP, &with_parents(&[(i, id(i))])).is_err());
    // i under j and j under i
    assert!(State::from_canonical(group::GROUP, &with_parents(&[(i, id(j)), (j, id(i))])).is_err());
}

#[test]
fn work_on_a_node_the_successor_lacks_goes_to_the_nearest_it_has() {
    let mut t = three();
    // Cy writes, Bo reacts to it, and neither reaches Ana before she
    // makes Cy a reader.
    let cy_said = t.cy.says(&mut t.spaces[2], "cy, unheard");
    let reaction = {
        let [_, b, c] = &mut t.spaces;
        sync(c, b, &t.bo.enc);
        let m = relationship::messages(b)
            .into_iter()
            .find(|m| m.text == "cy, unheard")
            .unwrap();
        let (id, _) = b
            .write_entry(
                &t.bo.log,
                &t.bo.device.space,
                vec![relationship::create_reaction(m.id, "+1")],
                Some(5),
            )
            .unwrap();
        id
    };
    let _ = cy_said;
    let named = [
        (t.ana.id(), OWNER),
        (t.bo.id(), WRITER),
        (t.cy.id(), group::READER),
    ];
    let keys = [
        t.ana.enc.public_key().clone(),
        t.bo.enc.public_key().clone(),
        t.cy.enc.public_key().clone(),
    ];
    let refs: Vec<_> = keys.iter().collect();
    let (s, _, _) = succeed(&mut t, &named, &refs);
    // Cy's message is not in the successor: Bo's reaction, sent again,
    // goes at the nearest node the successor has.
    let ops = succession::send_again(&t.spaces[1], &reaction, &s).expect("a reaction");
    let c = relationship::conversation(&s).unwrap();
    assert_eq!(
        ops[0].record().get(2).and_then(|v| v.as_bytes()),
        Some(&c[..])
    );
}

/// Writes `ops` as `who`, in their copy `i` of the group, and gives it to
/// the other two copies.
fn write_as(t: &mut Three, i: usize, ops: Vec<SpaceOp>) {
    let who = [&t.ana, &t.bo, &t.cy][i];
    t.spaces[i]
        .write(&who.log, &who.device.space, ops, Some(5))
        .unwrap();
    let encs = [&t.ana.enc, &t.bo.enc, &t.cy.enc];
    for j in 0..3 {
        if j != i {
            let (from, to) = if i < j {
                let (l, r) = t.spaces.split_at_mut(j);
                (&l[i], &mut r[0])
            } else {
                let (l, r) = t.spaces.split_at_mut(i);
                (&r[0], &mut l[j])
            };
            sync(from, to, encs[j]);
        }
    }
}

/// D92, as the mark was settled: a group is made for a call while field 3
/// of its conversation node holds only what its genesis wrote, true. Any
/// later write there, by anyone, of any value, makes it an ordinary group,
/// and nothing in that space makes it one again.
#[test]
fn only_a_genesis_makes_a_group_one_made_for_a_call() {
    assert!(!group::for_call(&three().spaces[0]), "an ordinary group");
    let t = three_for(true);
    assert!(t.spaces.iter().all(group::for_call), "made for a call");
    let value = |v: Option<bool>| v.map(cardinal_encoding::Value::from);
    // (who writes, what): the owner keeping it, an admin's or a writer's
    // true, a clearing set, and something that is not a bool
    let writes: [(usize, Option<cardinal_encoding::Value>); 5] = [
        (0, value(Some(false))),
        (0, value(Some(true))),
        (1, value(Some(true))),
        (2, None),
        (0, Some(cardinal_encoding::Value::from(1u64))),
    ];
    for (who, v) in writes {
        let mut t = three_for(true);
        let c = relationship::conversation(&t.spaces[0]).unwrap();
        write_as(
            &mut t,
            who,
            vec![SpaceOp::set(c, group::FOR_CALL, v.clone())],
        );
        for sp in &t.spaces {
            assert!(!group::for_call(sp), "after {who} wrote {v:?}");
        }
        // and the owner's true after that does not make it one again
        write_as(
            &mut t,
            0,
            vec![SpaceOp::set(c, group::FOR_CALL, value(Some(true)))],
        );
        assert!(!group::for_call(&t.spaces[1]), "set again after {v:?}");
    }
    // Keep this group, as the node writes it
    let mut t = three_for(true);
    let c = relationship::conversation(&t.spaces[0]).unwrap();
    write_as(&mut t, 0, vec![group::keep_group(c)]);
    assert!(!group::for_call(&t.spaces[2]));
    // the other fields are untouched by it
    assert_eq!(group::name(&t.spaces[2]), "Family");
}

/// A successor is made for a call only where its own genesis sets field 3
/// true: the owner's software does so where the group it succeeds was one
/// at the cut, and not otherwise. What it carried counts for nothing.
#[test]
fn a_successor_is_made_for_a_call_only_by_its_own_genesis() {
    let named = |t: &Three| [(t.ana.id(), OWNER), (t.bo.id(), WRITER)];
    let keys = |t: &Three| {
        [
            t.ana.enc.public_key().clone(),
            t.bo.enc.public_key().clone(),
        ]
    };
    // a call group, succeeded by software that sets it again
    let mut t = three_for(true);
    let (n, k) = (named(&t), keys(&t));
    let refs: Vec<_> = k.iter().collect();
    let (s, g, at_cut) = succeed(&mut t, &n, &refs);
    assert!(group::for_call(&s), "set again by the genesis");
    let mut bare = Space::open_genesis(&g, &[&t.bo.enc], None).unwrap();
    bare.set_initial_state(State::from_canonical(group::GROUP, &at_cut.canonical()).unwrap());
    bare.set_identities([t.ana.log.state(), t.bo.log.state()]);
    assert!(group::for_call(&bare), "as Bo reads it from the genesis");
    // the same, by software that does not set it again: only carried
    let mut t = three_for(true);
    let (n, k) = (named(&t), keys(&t));
    let refs: Vec<_> = k.iter().collect();
    let (s, _, _) = succeed_as(&mut t, &n, &refs, false);
    assert!(!group::for_call(&s), "a carried mark counts for nothing");
    // a call group kept as an ordinary one stays ordinary when succeeded
    let mut t = three_for(true);
    let c = relationship::conversation(&t.spaces[0]).unwrap();
    write_as(&mut t, 0, vec![group::keep_group(c)]);
    let (n, k) = (named(&t), keys(&t));
    let refs: Vec<_> = k.iter().collect();
    let (s, _, _) = succeed(&mut t, &n, &refs);
    assert!(!group::for_call(&s), "kept, then succeeded");
    // and an ordinary one too
    let mut t = three();
    let (n, k) = (named(&t), keys(&t));
    let refs: Vec<_> = k.iter().collect();
    let (s, _, _) = succeed(&mut t, &n, &refs);
    assert!(!group::for_call(&s));
}

/// D92: a `set` of field 3 written beside what the genesis wrote stands
/// beside it, and the group is an ordinary one from then on; so are two
/// writes made apart, by two members who had not seen each other's.
#[test]
fn a_write_beside_or_two_apart_make_a_call_group_ordinary() {
    let value = |v: bool| Some(cardinal_encoding::Value::from(v));
    // beside: the genesis's true is still there, with another
    let mut t = three_for(true);
    let c = relationship::conversation(&t.spaces[0]).unwrap();
    write_as(
        &mut t,
        1,
        vec![SpaceOp::set_beside(c, group::FOR_CALL, value(true))],
    );
    for sp in &t.spaces {
        let n = sp.state().node(&c).unwrap();
        assert_eq!(n.values(group::FOR_CALL).len(), 2, "beside, not over");
        assert!(!group::for_call(sp), "a write beside the genesis's");
    }
    // apart: Bo and Cy each write, neither seeing the other's
    let mut t = three_for(true);
    let c = relationship::conversation(&t.spaces[0]).unwrap();
    for (i, v) in [(1, true), (2, false)] {
        let who = [&t.ana, &t.bo, &t.cy][i];
        t.spaces[i]
            .write(
                &who.log,
                &who.device.space,
                vec![SpaceOp::set(c, group::FOR_CALL, value(v))],
                Some(5),
            )
            .unwrap();
    }
    let encs = [&t.ana.enc, &t.bo.enc, &t.cy.enc];
    for (from, to) in [(1, 0), (2, 0), (1, 2), (2, 1)] {
        let (f, tt) = if from < to {
            let (l, r) = t.spaces.split_at_mut(to);
            (&l[from], &mut r[0])
        } else {
            let (l, r) = t.spaces.split_at_mut(from);
            (&r[0], &mut l[to])
        };
        sync(f, tt, encs[to]);
    }
    for sp in &t.spaces {
        assert!(!group::for_call(sp), "two writes apart");
    }
}

/// "The genesis creates one conversation node" (`profiles.md#relationship`):
/// the group's name and its mark are read from that node and no other. A
/// second conversation node a member writes under the root, whatever its
/// name, displaces nothing, nor does deleting it, or writing the mark on
/// it; and messages are still written under the genesis's.
#[test]
fn a_second_conversation_node_displaces_nothing() {
    use cardinal_space::{NodeKind, ROOT};
    let mut t = three_for(true);
    let c = relationship::conversation(&t.spaces[0]).unwrap();
    // Bo, a writer, makes one whose name sorts before "conversation"
    let fields = Record::new().with(1, "Not Family");
    let op = SpaceOp::create(
        NodeKind::Uint(relationship::CONVERSATION),
        ROOT,
        "a",
        fields,
    );
    write_as(&mut t, 1, vec![op]);
    let other = {
        let st = t.spaces[0].state();
        let kids = st.children(&ROOT);
        let found = kids
            .into_iter()
            .find(|n| n.kind == NodeKind::Uint(relationship::CONVERSATION) && n.id != c);
        found.expect("the second one").id
    };
    for sp in &t.spaces {
        assert_eq!(relationship::conversation(sp), Some(c));
        assert_eq!(group::name(sp), "Family");
        assert!(group::for_call(sp), "still a call group");
    }
    // the mark written on the second one: nothing changes
    let keep = vec![group::keep_group(other)];
    write_as(&mut t, 2, keep);
    assert!(group::for_call(&t.spaces[0]), "kept on the wrong node");
    // a group kept on its own node stays kept, with the second deleted
    write_as(&mut t, 0, vec![group::keep_group(c)]);
    write_as(&mut t, 1, vec![SpaceOp::delete(other)]);
    for sp in &t.spaces {
        assert!(!group::for_call(sp), "made a call group again");
        assert_eq!(relationship::conversation(sp), Some(c));
    }
    t.cy.says(&mut t.spaces[2], "hello there");
    assert!(said(&t.spaces[2]).contains(&"hello there".to_owned()));
}

/// "Which node is the conversation" (`profiles.md#relationship`): the one
/// the genesis created, the lowest in rank of kind 1, wherever it has been
/// moved; a successor carries it with its rank, so it is the same node
/// there, deleted or not. A second one a writer made, whatever its name,
/// is not it, in the space or in a successor.
#[test]
fn a_successor_reads_the_conversation_its_first_genesis_made() {
    use cardinal_space::{NodeKind, ROOT};
    let mut t = three();
    let c = relationship::conversation(&t.spaces[0]).unwrap();
    // Bo makes another, named to come first among the root's children
    let fields = Record::new().with(1, "Not Family");
    let kind = NodeKind::Uint(relationship::CONVERSATION);
    write_as(&mut t, 1, vec![SpaceOp::create(kind, ROOT, "a", fields)]);
    // Ana moves the real one into a folder of its own
    write_as(
        &mut t,
        0,
        vec![SpaceOp::create(
            NodeKind::Uint(7),
            ROOT,
            "folder",
            Record::new(),
        )],
    );
    let folder = {
        let st = t.spaces[0].state();
        let kids = st.children(&ROOT);
        kids.into_iter().find(|n| n.name == "folder").unwrap().id
    };
    write_as(&mut t, 0, vec![SpaceOp::mv(c, folder, "conversation")]);
    for sp in &t.spaces {
        assert_eq!(relationship::conversation(sp), Some(c), "moved");
        assert_eq!(group::name(sp), "Family");
    }
    let named = [(t.ana.id(), OWNER), (t.bo.id(), WRITER)];
    let keys = [
        t.ana.enc.public_key().clone(),
        t.bo.enc.public_key().clone(),
    ];
    let refs: Vec<_> = keys.iter().collect();
    let (mut s, _, _) = succeed(&mut t, &named, &refs);
    assert_eq!(relationship::conversation(&s), Some(c), "in the successor");
    assert_eq!(group::name(&s), "Family");
    // deleted there, it is still the node the name is read from, and
    // nothing is written under it
    s.write(
        &t.ana.log,
        &t.ana.device.space,
        vec![SpaceOp::delete(c)],
        Some(4),
    )
    .unwrap();
    assert_eq!(relationship::the_conversation(&s), Some(c));
    assert_eq!(relationship::conversation(&s), None);
    assert_eq!(group::name(&s), "Family");
}

/// Who may ring someone only offered a group (`calls.md#someone-only-offered-the-group`,
/// "Someone only offered the group"): a contact a valid entry of whose
/// added them, the genesis included, with no valid `leave` of theirs
/// descending from it. The genesis counts even where another addition of
/// them came since; and a leave taken back by a later addition still
/// stands between the person and the addition before it.
#[test]
fn whoever_added_someone_is_read_from_every_valid_addition_and_leave() {
    let mut t = three();
    let (ana, bo, cy) = (t.ana.id(), t.bo.id(), t.cy.id());
    write_as(&mut t, 0, vec![SpaceOp::add_member(bo, ADMIN)]);
    // Bo adds Cy, whom Ana's genesis named, again
    write_as(&mut t, 1, vec![SpaceOp::add_member(cy, WRITER)]);
    for sp in &t.spaces {
        assert!(sp.added_by_and_not_left(&cy, &ana), "by the genesis");
        assert!(sp.added_by_and_not_left(&cy, &bo), "by Bo's");
    }
    // Ana adds him once more; he leaves; Bo adds him back
    write_as(&mut t, 0, vec![SpaceOp::add_member(cy, WRITER)]);
    write_as(&mut t, 2, vec![SpaceOp::leave()]);
    write_as(&mut t, 1, vec![SpaceOp::add_member(cy, WRITER)]);
    for sp in &t.spaces {
        assert!(!sp.added_by_and_not_left(&cy, &ana), "he left after Ana's");
        assert!(sp.added_by_and_not_left(&cy, &bo), "Bo's came after");
    }
}

/// `state.md#canonical-state`, "Exact or refused" (D155): a device refuses a
/// canonical state that is not, byte for byte, the canonical state of the
/// state it describes. Each change below leaves something any reader could
/// make sense of, and each is refused; the same state written exactly, and
/// one with two values in their order, are read.
#[test]
fn a_canonical_state_that_is_not_exact_is_refused() {
    let t = three();
    let canonical = t.spaces[0].state().canonical();
    assert!(State::from_canonical(group::GROUP, &canonical).is_ok());
    let records: Vec<Value> = canonical.list(1).unwrap().to_vec();
    let with = |rs: Vec<Value>| canonical.clone().with(1, Value::list(rs));
    let placed: Vec<usize> = (0..records.len())
        .filter(|&i| records[i].as_record().unwrap().get(2).is_some())
        .collect();
    assert!(placed.len() >= 2, "the state has nodes");
    let (i, j) = (placed[0], placed[1]);
    let edit = |k: usize, f: &dyn Fn(Record) -> Record| {
        let mut rs = records.clone();
        rs[k] = f(rs[k].as_record().unwrap().clone()).into();
        with(rs)
    };
    let without = |mut r: Record, key: u64| {
        r.remove(key);
        r
    };
    // a field with a value: to add a second value before or after it
    let (fk, fv) = {
        let r = records[i].as_record().unwrap();
        let f = r.list(5).unwrap()[0].as_record().unwrap().clone();
        (f.uint(1).unwrap(), f.list(2).unwrap().to_vec())
    };
    let two_values = |first: bool| {
        edit(i, &|r: Record| {
            let mut fields = r.list(5).unwrap().to_vec();
            let other: Value = Record::new().with(1, [0u8; 32]).with(2, 7u32).into();
            let mut vs = fv.clone();
            if first {
                vs.insert(0, other);
            } else {
                vs.push(other);
            }
            fields[0] = Record::new().with(1, fk).with(2, Value::list(vs)).into();
            r.with(5, Value::list(fields))
        })
    };
    // values in entry id order: read
    assert!(State::from_canonical(group::GROUP, &two_values(true)).is_ok());
    // taken down (field 13, D335): read, and kept as it is
    let down = edit(i, &|r| r.with(13, true));
    let back = State::from_canonical(group::GROUP, &down).unwrap();
    assert_eq!(back.nodes().filter(|n| n.taken_down).count(), 1);
    assert_eq!(back.canonical(), down);
    let refused = [
        ("values out of order", two_values(false)),
        ("records out of order", {
            let mut rs = records.clone();
            rs.swap(i, j);
            with(rs)
        }),
        ("two records for one id", {
            let mut rs = records.clone();
            rs.insert(i, rs[i].clone());
            with(rs)
        }),
        ("field 6 left out", edit(i, &|r| without(r, 6))),
        ("field 8 left out", edit(i, &|r| without(r, 8))),
        ("a field no record has", edit(i, &|r| r.with(14, 1u32))),
        ("not taken down, said", edit(i, &|r| r.with(13, false))),
        ("taken down, not as true", edit(i, &|r| r.with(13, 2u32))),
        (
            "a field with no values",
            edit(i, &|r| {
                let mut fields = r.list(5).unwrap().to_vec();
                fields.push(
                    Record::new()
                        .with(1, 999u32)
                        .with(2, Value::list(Vec::<Value>::new()))
                        .into(),
                );
                r.with(5, Value::list(fields))
            }),
        ),
        ("ranks not counted from 0", {
            let mut rs = records.clone();
            for k in &placed {
                let r = rs[*k].as_record().unwrap().clone();
                let rank = r.uint(10).unwrap();
                rs[*k] = r.with(10, rank + 1).into();
            }
            with(rs)
        }),
    ];
    for (what, bad) in refused {
        assert!(
            State::from_canonical(group::GROUP, &bad).is_err(),
            "{what} is refused"
        );
    }
}

/// D162 (`spaces.md#entries`, field 5): an entry may have no ops, as a join
/// with nothing else to say does. It is written and read as any entry, is
/// valid, accepts the space for its author, and changes nothing in the
/// state.
#[test]
fn an_entry_with_no_ops_is_valid_and_changes_nothing() {
    let (ana, bo) = (person(1), person(2));
    let mut ops = group::genesis_ops_for(ana.id(), "Family", false);
    ops.push(SpaceOp::add_member(bo.id(), WRITER));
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
    assert!(!a.accepted_by(&bo.id()));
    let before = a.state().root_hash();
    let (id, _) = b
        .write_entry(&bo.log, &bo.device.space, Vec::new(), Some(2))
        .unwrap();
    sync(&b, &mut a, &ana.enc);
    assert!(a.dag().contains(&id));
    assert!(a.validity().is_valid(&id));
    assert!(a.accepted_by(&bo.id()));
    assert_eq!(a.state().root_hash(), before);
}

/// `spaces.md#a-succession-by-a-device-that-is-later-removed`: a `keep` of
/// a `succeed` is written on it, and any other `keep` never on one that
/// does not count, so that what the group writes after a review is not
/// closed when the succession the review left waiting is kept later.
#[test]
fn a_keep_written_beside_a_fallen_succeed_does_not_descend_from_it() {
    let mut t = three();
    let phone = DeviceKeys::generate();
    t.ana.add_phone(&phone);
    let st = t.ana.log.state();
    t.spaces[0].set_identity(st);
    let a = &mut t.spaces[0];
    let on = SpaceOp::hand_on_naming([7; 32], &[], [0; 32], Some(t.cy.id()));
    let mine = SpaceOp::create(NodeKind::Uint(2), ROOT, "mine", Record::new());
    let (said, _) = a
        .write_entry(&t.ana.log, &phone.space, vec![mine], Some(3))
        .unwrap();
    let (end, _) = a
        .write_entry(&t.ana.log, &phone.space, vec![on], Some(4))
        .unwrap();
    t.ana.remove(&phone);
    a.set_identity(t.ana.log.state());
    assert_eq!(a.successor(), None);
    let key = a.entry(&end).unwrap().signer();
    let keep = |x: &EntryId| vec![SpaceOp::keep(key, &[*x])];
    let (k, _) = a
        .write_keeps(&t.ana.log, &t.ana.device.space, keep(&said), None)
        .unwrap();
    assert!(!a.dag().is_ancestor(&end, &k));
    let later = SpaceOp::create(NodeKind::Uint(2), ROOT, "x", Record::new());
    let (later, _) = a
        .write_entry(&t.ana.log, &t.ana.device.space, vec![later], Some(5))
        .unwrap();
    let (k2, _) = a
        .write_keeps(&t.ana.log, &t.ana.device.space, keep(&end), Some(&end))
        .unwrap();
    assert_eq!(a.dag().parents(&k2), [end]);
    assert_eq!(a.successor(), Some([7; 32]));
    for x in [said, end, k, later] {
        assert!(a.validity().is_valid(&x));
    }
    assert!(
        !a.validity().is_valid(&k2),
        "closed, and counts all the same"
    );
}

/// D190 (`spaces.md#following`, condition 2): the cut is in the causal
/// past of *some* valid `succeed` naming the successor. One more `succeed`
/// naming it, written with older parents (as whoever broke the old suite
/// could write as the owner), does not stop a member following.
#[test]
fn one_more_succeed_with_old_parents_is_no_veto() {
    let mut t = three();
    let named = [(t.ana.id(), OWNER), (t.bo.id(), WRITER)];
    let keys = [
        t.ana.enc.public_key().clone(),
        t.bo.enc.public_key().clone(),
    ];
    let refs: Vec<_> = keys.iter().collect();
    let (s, g, _) = succeed(&mut t, &named, &refs);
    let mine = Space::open_genesis(&g, &[&t.bo.enc], None).unwrap();
    let cut = mine.succession().unwrap().cut.clone();
    let [a, b, _] = &mut t.spaces;
    a.write_concurrent(
        &t.ana.log,
        &t.ana.device.space,
        &cut,
        vec![SpaceOp::succeed_naming(s.id(), &[], [0; 32])],
        Some(4),
    )
    .unwrap();
    assert_eq!(a.succeeds_naming(&s.id()).len(), 2);
    sync(a, b, &t.bo.enc);
    assert_eq!(b.succeeds_naming(&s.id()).len(), 2);
    assert_eq!(
        succession::verdict(b, &mine, &t.bo.id(), false),
        Verdict::Follow
    );
}

/// D334 (`spaces.md#following`, conditions 1 and "Not what it says"): a
/// `succeed` says whose the successor is, the new owner of field 5 or the
/// old owner without it, and a successor whose genesis names another is
/// neither followed nor offered. A thief who leaves out the new owner, so
/// that the person's other devices would vouch for it, gets nowhere.
#[test]
fn a_succeed_that_names_another_owner_than_the_genesis_is_not_followed() {
    // who writes the successor as its owner (0 is Ana, 2 is Cy), whom the
    // `succeed` says, and what Bo's device makes of it
    enum Says {
        Nothing,
        Nobody,
        Person(usize),
    }
    for (by, says, stands) in [
        (0, Says::Nothing, Some(Verdict::Follow)),
        (0, Says::Person(2), None),
        (0, Says::Nobody, None),
        (2, Says::Person(2), Some(Verdict::HandedOn)),
        (2, Says::Nothing, None),
        (2, Says::Nobody, None),
        (2, Says::Person(1), None),
    ] {
        let mut t = three();
        let ids = [t.ana.id(), t.bo.id(), t.cy.id()];
        let cut = t.spaces[0].heads();
        let from = Succession {
            succeeds: Some(t.spaces[0].id()),
            initial_state: Some(Record::new()),
            cut,
            ..Succession::default()
        };
        let owner = [&t.ana, &t.bo, &t.cy][by];
        let named = ids.iter().enumerate().map(|(i, w)| {
            let role = if i == by { OWNER } else { WRITER };
            SpaceOp::add_member(*w, role)
        });
        let (_, g) = Space::create_successor(
            group::GROUP,
            &from,
            EpochKey::generate(),
            State::from_canonical(group::GROUP, &t.spaces[0].state().canonical()).unwrap(),
            &owner.log,
            &owner.device.space,
            &[t.bo.enc.public_key(), owner.enc.public_key()],
            named.collect(),
            Some(2),
        )
        .unwrap();
        let new = Space::open_genesis(&g, &[&t.bo.enc], None).unwrap();
        let end = match says {
            Says::Nothing => SpaceOp::succeed_naming(new.id(), &[], [0; 32]),
            Says::Nobody => SpaceOp::hand_on_naming(new.id(), &[], [0; 32], None),
            Says::Person(i) => SpaceOp::hand_on_naming(new.id(), &[], [0; 32], Some(ids[i])),
        };
        let [a, b, _] = &mut t.spaces;
        a.write(&t.ana.log, &t.ana.device.space, vec![end], Some(3))
            .unwrap();
        sync(a, b, &t.bo.enc);
        assert_eq!(
            b.successor(),
            Some(new.id()),
            "it ends the space all the same"
        );
        let made_of_it = succession::verdict(b, &new, &t.bo.id(), false);
        match stands {
            Some(v) => assert_eq!(made_of_it, v),
            None => assert!(
                matches!(made_of_it, Verdict::NotWhatItSays(_)),
                "{made_of_it:?}"
            ),
        }
    }
}

/// D190 (M1, `spaces.md#following`): a suite move needs no `succeed`. A
/// successor of the owner's that nothing names is not what it says, unless
/// it is a move: tried here with a stand-in, since this software has no
/// suite that replaces suite 1 (`succession::is_move` is never true yet).
#[test]
fn a_suite_move_needs_no_succeed() {
    let t = three();
    let named = [(t.ana.id(), OWNER), (t.bo.id(), WRITER)];
    let keys = [
        t.ana.enc.public_key().clone(),
        t.bo.enc.public_key().clone(),
    ];
    let refs: Vec<_> = keys.iter().collect();
    // the successor's genesis, held by Bo, and no `succeed` written
    let a = &t.spaces[0];
    let cut = a.heads();
    let from = Succession {
        succeeds: Some(a.id()),
        initial_state: Some(Record::new()),
        cut,
        ..Succession::default()
    };
    let (_, g) = Space::create_successor(
        group::GROUP,
        &from,
        EpochKey::generate(),
        State::from_canonical(group::GROUP, &a.state().canonical()).unwrap(),
        &t.ana.log,
        &t.ana.device.space,
        &refs,
        named
            .iter()
            .map(|(w, r)| SpaceOp::add_member(*w, *r))
            .collect(),
        Some(2),
    )
    .unwrap();
    let mine = Space::open_genesis(&g, &[&t.bo.enc], None).unwrap();
    let b = &t.spaces[1];
    assert!(!succession::is_move(b, &mine), "suite 1 replaces none");
    assert_eq!(
        succession::verdict(b, &mine, &t.bo.id(), false),
        Verdict::NotWhatItSays("nothing valid names it")
    );
    assert_eq!(
        succession::verdict_as(b, &mine, &t.bo.id(), false, true),
        Verdict::Follow
    );
}

/// The messages of `sp` as a window has them: the text of each, or that it
/// was taken down.
fn shown(sp: &Space) -> Vec<String> {
    let all = relationship::messages(sp).into_iter();
    all.map(|m| {
        assert!(!m.taken_down || (m.text.is_empty() && m.reactions.is_empty()));
        match m.taken_down {
            true => "(taken down)".into(),
            false => m.text,
        }
    })
    .collect()
}

/// `state.md#what-the-owner-takes-down` (D335): the owner takes somebody
/// else's message down and puts it back, and nobody else does either. What
/// its writer does, before, beside or after, does not bring it back, and
/// their own deleting is apart from it.
#[test]
fn the_owner_takes_a_message_down_and_puts_it_back() {
    let mut t = three();
    let e = t.bo.says(&mut t.spaces[1], "a picture of Cy");
    let m = created(&e, 0);
    all_synced(&mut t);
    let hello = ["hello from ana", "hello from bo", "hello from cy"];
    let with = |last: &str| {
        let mut all: Vec<String> = hello.iter().map(|h| h.to_string()).collect();
        all.push(last.into());
        all
    };
    // a reaction beneath it, and two edits written on old parents
    put(
        &mut t.spaces[2],
        &t.cy,
        vec![relationship::create_reaction(m, "!")],
    );
    put(
        &mut t.spaces[1],
        &t.bo,
        vec![relationship::edit_message(m, "look at Cy")],
    );
    put(&mut t.spaces[0], &t.ana, vec![SpaceOp::delete(m)]);
    // Cy may not: his whole entry does nothing
    let refused = put(&mut t.spaces[2], &t.cy, vec![SpaceOp::delete(m)]);
    all_synced(&mut t);
    for sp in &t.spaces {
        assert!(!sp.state().is_accepted(&refused));
        assert_eq!(shown(sp), with("(taken down)"), "it yields to nothing");
        let n = node_of(sp, &m);
        assert!(n.taken_down && !n.deleted && !n.delete_conflict);
        assert!(!sp.state().is_visible(&m) && sp.state().is_taken_down(&m));
        let below: Vec<_> = sp.state().children(&m).iter().map(|n| n.id).collect();
        assert_eq!(below.len(), 1);
        assert!(!sp.state().is_visible(&below[0]), "what is beneath is gone");
    }
    // neither its writer's edit nor their restore brings it back, nor
    // anyone else's; nor does the owner change what it says
    put(
        &mut t.spaces[1],
        &t.bo,
        vec![relationship::edit_message(m, "again")],
    );
    put(&mut t.spaces[1], &t.bo, vec![SpaceOp::restore(m)]);
    put(&mut t.spaces[2], &t.cy, vec![SpaceOp::restore(m)]);
    let changed = put(
        &mut t.spaces[0],
        &t.ana,
        vec![relationship::edit_message(m, "nothing")],
    );
    let moved = put(&mut t.spaces[0], &t.ana, vec![SpaceOp::mv(m, ROOT, "")]);
    let beside_it = put(&mut t.spaces[0], &t.ana, vec![beside(SpaceOp::delete(m))]);
    all_synced(&mut t);
    for x in [changed, moved, beside_it] {
        assert!(!t.spaces[1].state().is_accepted(&x));
    }
    assert_eq!(shown(&t.spaces[1]), with("(taken down)"));
    // the owner does, with the edits made meanwhile
    put(&mut t.spaces[0], &t.ana, vec![SpaceOp::restore(m)]);
    all_synced(&mut t);
    assert_eq!(shown(&t.spaces[2]), with("again"));
    // the writer's deleting is theirs: the owner's word does not undo it,
    // and theirs does not undo the owner's
    put(&mut t.spaces[1], &t.bo, vec![SpaceOp::delete(m)]);
    all_synced(&mut t);
    assert_eq!(shown(&t.spaces[2]), hello);
    put(&mut t.spaces[0], &t.ana, vec![SpaceOp::delete(m)]);
    put(&mut t.spaces[0], &t.ana, vec![SpaceOp::restore(m)]);
    all_synced(&mut t);
    assert_eq!(shown(&t.spaces[2]), hello, "deleted by its writer still");
    put(&mut t.spaces[0], &t.ana, vec![SpaceOp::delete(m)]);
    put(&mut t.spaces[1], &t.bo, vec![SpaceOp::restore(m)]);
    all_synced(&mut t);
    let n = node_of(&t.spaces[2], &m);
    assert!(n.taken_down && !n.deleted);
    assert_eq!(shown(&t.spaces[2]), with("(taken down)"));
}

/// An admin is not the owner, and has no say over what others wrote.
#[test]
fn an_admin_takes_nothing_down() {
    let mut t = three();
    let e = t.cy.says(&mut t.spaces[2], "mine");
    let m = created(&e, 0);
    put(
        &mut t.spaces[0],
        &t.ana,
        vec![SpaceOp::add_member(t.bo.id(), ADMIN)],
    );
    all_synced(&mut t);
    let x = put(&mut t.spaces[1], &t.bo, vec![SpaceOp::delete(m)]);
    all_synced(&mut t);
    assert!(!t.spaces[0].state().is_accepted(&x));
    assert_eq!(said(&t.spaces[0]).last().unwrap(), "mine");
}

/// Two devices of the owner's that take it down and put it back at once:
/// the last in log order stands, on every copy.
#[test]
fn of_the_owners_two_words_the_last_in_log_order_stands() {
    let mut downs = [0, 0];
    for _ in 0..12 {
        let mut t = three();
        let e = t.bo.says(&mut t.spaces[1], "this");
        let m = created(&e, 0);
        all_synced(&mut t);
        // Ana's other device, on the copy Bo holds
        let phone = DeviceKeys::generate();
        t.ana.add_phone(&phone);
        for sp in &mut t.spaces {
            sp.set_identities([t.ana.log.state(), t.bo.log.state(), t.cy.log.state()]);
        }
        put(&mut t.spaces[0], &t.ana, vec![SpaceOp::delete(m)]);
        let ops = vec![SpaceOp::delete(m), SpaceOp::restore(m)];
        let wrote = t.spaces[1].write_entry(&t.ana.log, &phone.space, ops, Some(4));
        let other = wrote.unwrap().0;
        all_synced(&mut t);
        let last = t.spaces[0].dag().position(&other);
        let after = t.spaces[0].dag().len() - 1 == last.unwrap();
        assert_eq!(node_of(&t.spaces[2], &m).taken_down, !after);
        downs[usize::from(after)] += 1;
    }
    assert!(downs.iter().all(|n| *n > 0), "both orders came: {downs:?}");
}

/// A successor carries what was taken down as that, to one added later too,
/// and its owner may put it back; a fresh start leaves it behind.
#[test]
fn what_was_taken_down_stays_down_in_a_successor() {
    let mut t = three();
    let e = t.bo.says(&mut t.spaces[1], "a picture of Cy");
    let m = created(&e, 0);
    all_synced(&mut t);
    put(
        &mut t.spaces[2],
        &t.cy,
        vec![relationship::create_reaction(m, "!")],
    );
    all_synced(&mut t);
    put(&mut t.spaces[0], &t.ana, vec![SpaceOp::delete(m)]);
    all_synced(&mut t);
    let named = [(t.ana.id(), OWNER), (t.bo.id(), WRITER)];
    let keys = [
        t.ana.enc.public_key().clone(),
        t.bo.enc.public_key().clone(),
    ];
    let refs: Vec<_> = keys.iter().collect();
    let (mut s, g, at_cut) = succeed(&mut t, &named, &refs);
    assert_eq!(shown(&s).last().unwrap(), "(taken down)");
    assert!(node_of(&s, &m).taken_down);
    let fresh = at_cut.without_deleted().unwrap();
    assert!(fresh.node(&m).is_none(), "a fresh start leaves it");
    assert!(fresh.nodes().all(|n| n.parent != m), "and what is beneath");
    assert!(at_cut.node(&m).is_some());
    // Bo's copy, from what is handed over
    let start = State::from_canonical(group::GROUP, &at_cut.canonical()).unwrap();
    let mut b = Space::open_genesis(&g, &[&t.bo.enc], None).unwrap();
    b.set_initial_state(start);
    b.set_identities([t.ana.log.state(), t.bo.log.state(), t.cy.log.state()]);
    assert_eq!(shown(&b).last().unwrap(), "(taken down)");
    put(
        &mut b,
        &t.bo,
        vec![relationship::edit_message(m, "still here")],
    );
    put(&mut b, &t.bo, vec![SpaceOp::restore(m)]);
    sync(&b, &mut s, &t.ana.enc);
    settled(&s);
    assert_eq!(shown(&s).last().unwrap(), "(taken down)");
    put(&mut s, &t.ana, vec![SpaceOp::restore(m)]);
    sync(&s, &mut b, &t.bo.enc);
    settled(&b);
    assert_eq!(shown(&b).last().unwrap(), "still here");
}

/// What an owner took down after the cut is taken down again in the
/// successor where they own it, and does not go with their other work into
/// one they do not.
#[test]
fn what_an_owner_took_down_late_is_sent_again_where_they_own_it() {
    let mut t = three();
    let e = t.bo.says(&mut t.spaces[1], "this");
    let m = created(&e, 0);
    all_synced(&mut t);
    let phone = DeviceKeys::generate();
    t.ana.add_phone(&phone);
    for sp in &mut t.spaces {
        sp.set_identities([t.ana.log.state(), t.bo.log.state(), t.cy.log.state()]);
    }
    let named = [(t.ana.id(), OWNER), (t.bo.id(), WRITER)];
    let keys = [
        t.ana.enc.public_key().clone(),
        t.bo.enc.public_key().clone(),
    ];
    let refs: Vec<_> = keys.iter().collect();
    let (mut s, _, at_cut) = succeed(&mut t, &named, &refs);
    // her phone, which has not heard, on the copy Bo holds
    let c = relationship::conversation(&t.spaces[1]).unwrap();
    let ops = vec![SpaceOp::delete(m), relationship::create_message(c, "why")];
    let b = &mut t.spaces[1];
    let (late, _) = b
        .write_entry(&t.ana.log, &phone.space, ops, Some(4))
        .unwrap();
    let again = succession::send_again(b, &late, &s).unwrap();
    assert_eq!(again.len(), 2);
    put(&mut s, &t.ana, again);
    assert_eq!(shown(&s).last().unwrap(), "why");
    assert!(node_of(&s, &m).taken_down);
    // where Bo owns what comes after, it is his to say
    let mut his = handed_to_bo(&t, &at_cut);
    let ops = succession::send_again(&t.spaces[1], &late, &his).unwrap();
    assert_eq!(ops.len(), 1, "her message alone");
    let x = put(&mut his, &t.ana, ops);
    assert!(his.state().is_accepted(&x));
    assert!(!node_of(&his, &m).taken_down);
}

/// A successor of the group that Bo owns, with Ana a member, starting from
/// `start`.
fn handed_to_bo(t: &Three, start: &State) -> Space {
    let from = Succession {
        succeeds: Some(t.spaces[0].id()),
        initial_state: Some(Record::new().with(1, start.root_hash())),
        cut: t.spaces[0].heads(),
        ..Succession::default()
    };
    let (mut s, _) = Space::create_successor(
        group::GROUP,
        &from,
        EpochKey::generate(),
        State::from_canonical(group::GROUP, &start.canonical()).unwrap(),
        &t.bo.log,
        &t.bo.device.space,
        &[t.bo.enc.public_key(), t.ana.enc.public_key()],
        vec![
            SpaceOp::add_member(t.bo.id(), OWNER),
            SpaceOp::add_member(t.ana.id(), WRITER),
        ],
        Some(2),
    )
    .unwrap();
    s.set_identities([t.ana.log.state(), t.bo.log.state(), t.cy.log.state()]);
    s
}

/// The owner is whoever the space's own genesis names: in a successor that
/// was handed on, the new owner puts back what the one before took down,
/// and the one before no longer does.
#[test]
fn the_new_owner_puts_back_what_the_one_before_took_down() {
    let mut t = three();
    let e = t.cy.says(&mut t.spaces[2], "this");
    let m = created(&e, 0);
    all_synced(&mut t);
    put(&mut t.spaces[0], &t.ana, vec![SpaceOp::delete(m)]);
    let mut s = handed_to_bo(&t, t.spaces[0].state());
    assert_eq!(shown(&s).last().unwrap(), "(taken down)");
    let x = put(&mut s, &t.ana, vec![SpaceOp::restore(m)]);
    assert!(!s.state().is_accepted(&x));
    assert_eq!(shown(&s).last().unwrap(), "(taken down)");
    put(&mut s, &t.bo, vec![SpaceOp::restore(m)]);
    settled(&s);
    assert_eq!(shown(&s).last().unwrap(), "this");
}

/// Messages, reactions, folders, edits, deletes and restores by everyone,
/// apart and together: the state as it came, worked out again and by the
/// definition is one state, and a node is down where the owner's last word
/// on it in log order is a `delete`, whatever else was said.
#[test]
fn what_the_owner_takes_down_comes_out_alike_however_it_comes() {
    use cardinal_space::SpaceOpBody;
    let mut down = 0;
    for seed in 1u64..13 {
        let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let mut roll = move |n: usize| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x % n as u64) as usize
        };
        let mut t = three();
        let c = relationship::conversation(&t.spaces[0]).unwrap();
        let mut nodes: Vec<NodeId> = {
            let all = relationship::messages(&t.spaces[0]).into_iter();
            all.map(|m| m.id).collect()
        };
        for _ in 0..30 {
            let who = roll(3);
            let p = [&t.ana, &t.bo, &t.cy][who];
            let sp = &mut t.spaces[who];
            let known: Vec<_> = nodes
                .iter()
                .filter(|n| sp.state().node(n).is_some())
                .copied()
                .collect();
            let (mut ops, mut made) = (Vec::new(), Vec::new());
            for _ in 0..1 + roll(2) {
                // mostly what the entry may name: a writer their own nodes,
                // and the owner somebody else's
                let mut n = known[roll(known.len())];
                for _ in 0..roll(8) {
                    let owner = sp.state().owner_of(&n);
                    if owner.is_none_or(|w| (w == p.id()) == (who != 0)) {
                        break;
                    }
                    n = known[roll(known.len())];
                }
                let what = match who {
                    0 => roll(14).min(9),
                    _ => roll(9),
                };
                ops.push(match what {
                    0 => relationship::create_message(c, "more"),
                    1 => relationship::create_reaction(n, "+"),
                    2 => folder("f", n),
                    3 => relationship::edit_message(n, "changed"),
                    4 => SpaceOp::mv(n, known[roll(known.len())], ""),
                    5 | 6 => SpaceOp::restore(n),
                    _ => SpaceOp::delete(n),
                });
                if matches!(ops.last().unwrap().body(), SpaceOpBody::Create { .. }) {
                    made.push(ops.len() - 1);
                }
            }
            let e = put(sp, p, ops);
            nodes.extend(made.into_iter().map(|i| created(&e, i)));
            if roll(3) == 0 {
                let (from, to) = (roll(3), roll(3));
                if from != to {
                    let keys = [&t.ana, &t.bo, &t.cy][to];
                    let [from, to] = pair_of(&mut t.spaces, from, to);
                    sync(from, to, &keys.enc);
                }
            }
            settled(&t.spaces[who]);
        }
        all_synced(&mut t);
        let (sp, ana) = (&t.spaces[0], t.ana.id());
        let st = sp.state();
        let mut last: HashMap<NodeId, bool> = HashMap::new();
        for x in sp.dag().log_order().iter().filter(|x| st.is_accepted(x)) {
            let e = sp.entry(x).unwrap();
            for op in e.ops().iter().filter(|_| e.author() == ana) {
                let (n, d) = match op.body() {
                    SpaceOpBody::Delete { node, .. } => (*node, true),
                    SpaceOpBody::Restore { node } => (*node, false),
                    _ => continue,
                };
                if st.owner_of(&n).is_some_and(|w| w != ana) {
                    last.insert(n, d);
                }
            }
        }
        for n in st.nodes() {
            let said = last.get(&n.id) == Some(&true);
            assert_eq!(n.taken_down, said, "seed {seed}");
            down += usize::from(said);
            let took = st.deleted_in(n).filter(|_| n.author_owned());
            if let Some(e) = took.filter(|_| n.deleted) {
                // by its writer, or with a folder or message above it
                let by = sp.entry(&e).unwrap().author();
                let named = sp.entry(&e).unwrap().ops().iter().any(
                    |op| matches!(op.body(), SpaceOpBody::Delete { node, .. } if *node == n.id),
                );
                assert!(!named || by == n.creator, "seed {seed}");
            }
        }
        let back = State::from_canonical(group::GROUP, &st.canonical()).unwrap();
        assert_eq!(back.canonical(), st.canonical());
    }
    assert!(down > 12, "{down} taken down");
}

/// D383. A file in conflict goes through a succession with all its
/// versions, the main one still the main one; a save there leaves the
/// copies, and deleting one takes just that one. Who wrote a copy is not
/// carried, so its name says no device.
#[test]
fn a_file_in_conflict_is_carried_with_its_copies() {
    use cardinal_space::files::{Content, Files, Kinds};
    let text = |t: &str| Content::Inline(t.as_bytes().to_vec());
    let shown = |sp: &Space| -> Vec<(String, String)> {
        let f = Files::new(sp);
        let listed = f.list(&ROOT).into_iter();
        let one = |e: cardinal_space::files::DirEntry| {
            let mut all = f.content(&e.node);
            let v = match e.conflict_version {
                Some(v) => all.into_iter().find(|x| x.id() == v),
                None => all.pop(),
            };
            let Some(Content::Inline(t)) = v.and_then(|v| v.content) else {
                panic!("no content of {}", e.name);
            };
            (e.name, String::from_utf8(t).unwrap())
        };
        let mut all: Vec<_> = listed.map(one).collect();
        all.sort();
        all
    };
    let save = |sp: &Space, node: NodeId, t: &str| {
        let f = Files::new(sp);
        let main = f.content(&node).last().map(|v| v.id());
        f.replace_version(&node, main, &text(t))
    };

    let mut t = three();
    let make = Kinds::SHARED.create_file(ROOT, "f.txt", &text("first"), 0o644, None);
    let made = put(&mut t.spaces[0], &t.ana, vec![make]);
    let node = created(&made, 0);
    all_synced(&mut t);
    // all three change it while apart
    let ops = save(&t.spaces[0], node, "ana");
    put(&mut t.spaces[0], &t.ana, ops);
    let ops = save(&t.spaces[1], node, "bo");
    put(&mut t.spaces[1], &t.bo, ops);
    let ops = save(&t.spaces[2], node, "cy");
    put(&mut t.spaces[2], &t.cy, ops);
    all_synced(&mut t);
    let ops = save(&t.spaces[0], node, "the best of all");
    put(&mut t.spaces[0], &t.ana, ops);
    all_synced(&mut t);
    let before = shown(&t.spaces[0]);
    assert_eq!(before.len(), 3, "{before:?}");

    let named = [(t.ana.id(), OWNER), (t.bo.id(), WRITER)];
    let keys = [
        t.ana.enc.public_key().clone(),
        t.bo.enc.public_key().clone(),
    ];
    let refs: Vec<_> = keys.iter().collect();
    let (mut s, _, _) = succeed(&mut t, &named, &refs);
    let after = shown(&s);
    let texts = |s: &[(String, String)]| {
        let mut all: Vec<String> = s.iter().map(|x| x.1.clone()).collect();
        all.sort();
        all
    };
    assert_eq!(texts(&after), texts(&before));
    let main = ("f.txt".to_owned(), "the best of all".to_owned());
    assert!(before.contains(&main) && after.contains(&main), "{after:?}");
    let names: Vec<&str> = after.iter().map(|x| x.0.as_str()).collect();
    assert_eq!(
        names,
        ["f (conflict 2).txt", "f (conflict).txt", "f.txt"],
        "{after:?}"
    );

    // Saved there, the copies stay, with their names.
    let ops = save(&s, node, "on");
    put(&mut s, &t.ana, ops);
    let mut want = after.clone();
    want[2].1 = "on".to_owned();
    assert_eq!(shown(&s), want);
    // One of them deleted, the other is left.
    let ops = {
        let f = Files::new(&s);
        let gone = f.resolve("f (conflict).txt").unwrap().version;
        f.without_versions(&node, |v| Some(*v) == gone, None)
    };
    put(&mut s, &t.ana, ops);
    let left = texts(&shown(&s));
    assert!(left.len() == 2 && left.contains(&"on".to_owned()) && !left.contains(&want[1].1));
}

/// D383 with D106. A save made before its author heard of the end, sent
/// again, leaves the copy where it is, as it did there; and a file they
/// made goes as they last saved it, though somebody else changed it too.
#[test]
fn a_save_sent_again_leaves_the_copies() {
    use cardinal_space::files::{Content, Files, Kinds};
    let text = |t: &str| Content::Inline(t.as_bytes().to_vec());
    let texts = |sp: &Space, node: &NodeId| -> Vec<String> {
        let all = Files::new(sp).content(node).into_iter();
        let one = |v: cardinal_space::files::Version| match v.content {
            Some(Content::Inline(t)) => String::from_utf8(t).unwrap(),
            other => panic!("{other:?}"),
        };
        all.map(one).collect()
    };
    let save = |sp: &Space, node: NodeId, t: &str| {
        let f = Files::new(sp);
        let main = f.content(&node).last().map(|v| v.id());
        f.replace_version(&node, main, &text(t))
    };
    let mut t = three();
    let make = |name: &str, t: &str| Kinds::SHARED.create_file(ROOT, name, &text(t), 0o644, None);
    let made = put(&mut t.spaces[0], &t.ana, vec![make("f.txt", "first")]);
    let node = created(&made, 0);
    all_synced(&mut t);
    let ops = save(&t.spaces[1], node, "bo");
    put(&mut t.spaces[1], &t.bo, ops);
    let ops = save(&t.spaces[2], node, "cy");
    put(&mut t.spaces[2], &t.cy, ops);
    all_synced(&mut t);
    let both = texts(&t.spaces[1], &node);
    assert_eq!(both.len(), 2, "{both:?}");

    // Bo goes on without having heard: a save, and a file of his own that
    // Cy changes at the same time as he does.
    let ops = save(&t.spaces[1], node, "on");
    let saved = put(&mut t.spaces[1], &t.bo, ops);
    let new = put(&mut t.spaces[1], &t.bo, vec![make("new.txt", "one")]);
    let his = created(&new, 0);
    {
        let [_, b, c] = &mut t.spaces;
        sync(b, c, &t.cy.enc);
    }
    let ops = save(&t.spaces[2], his, "cy's");
    put(&mut t.spaces[2], &t.cy, ops);
    let ops = save(&t.spaces[1], his, "two");
    put(&mut t.spaces[1], &t.bo, ops);
    {
        let [_, b, c] = &mut t.spaces;
        sync(c, b, &t.bo.enc);
    }
    assert_eq!(texts(&t.spaces[1], &his).len(), 2);

    let named = [(t.ana.id(), OWNER), (t.bo.id(), WRITER)];
    let keys = [
        t.ana.enc.public_key().clone(),
        t.bo.enc.public_key().clone(),
    ];
    let refs: Vec<_> = keys.iter().collect();
    let (mut s, _, _) = succeed(&mut t, &named, &refs);
    assert_eq!(texts(&s, &node), both);
    let ops = succession::send_again(&t.spaces[1], &saved, &s).expect("a save");
    put(&mut s, &t.bo, ops);
    assert_eq!(texts(&s, &node), [both[0].as_str(), "on"]);
    let ops = succession::send_again(&t.spaces[1], &new, &s).expect("a file");
    let there = created(&put(&mut s, &t.bo, ops), 0);
    assert_eq!(texts(&s, &there), ["two"]);
}
