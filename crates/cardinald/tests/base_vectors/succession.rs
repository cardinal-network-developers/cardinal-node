//! `succession.json` (D303): the ops of a succession and those that come
//! before one, in one group: a `leave`, a `rotate`, a `keep`, a `succeed`,
//! and a successor's `start` with fields 3, 4, 6, 8 and 9.

use std::collections::HashMap;

use cardinal_space::entry::{draft_protocol, Succession};
use cardinal_space::group::{self, GROUP, WRITER};
use cardinal_space::{NodeId, State};

use super::*;

const LABEL: &str = "succession";
const NAME: &str = "Garden club";

/// Ana's log with the phone's space key listed, as identity.json's "A
/// space key" entry lists it.
fn ana_with_phone_key(a: &Ana) -> IdentityLog {
    let mut log = a.log.clone_for_vectors();
    let suite = cardinal_identity::suites::space_suite_1();
    log.append(
        &Fixed(&a.phone.signing, LISTED_RND),
        vec![IdentityOp::add_space_key(
            a.phone.key(),
            suite,
            &a.phone.space_key(),
        )],
    )
    .unwrap();
    log
}

/// The group up to Ben's leave: its genesis (Ana's admin device, naming
/// Ana owner and Ben a writer, with Ben's member node), a message by Ana's
/// phone, a folder by her admin device, and Ben's `leave`. Each entry and
/// its sealed form, in order.
fn garden(a: &Ana, log: &IdentityLog, ben: &Person) -> (Made, Vec<(EntryId, SealedEntry)>) {
    let mut ops = group::genesis_ops(log.id(), NAME);
    ops.push(SpaceOp::add_member(ben.id(), WRITER));
    ops.push(group::create_member(&ben.id(), "Ben", true));
    let mut m = made_space(
        log,
        &a.admin,
        LABEL,
        GROUP,
        ops,
        &[("ana", a.enc2.public_key()), ("ben", ben.enc.public_key())],
        &a.enc2,
    );
    m.space.set_identity(ben.log.state());
    let sp = &mut m.space;
    let conversation = relationship::the_conversation(sp).unwrap();
    let out = vec![
        sp.write_entry(
            log,
            &a.phone.space,
            vec![relationship::create_message(
                conversation,
                "The seeds are in the shed",
            )],
            Some(SPACE_TIME + 1000),
        )
        .unwrap(),
        sp.write_entry(
            log,
            &a.admin.space,
            vec![cardinal_space::files::Kinds::SHARED.create_folder(ROOT, "Old plans")],
            Some(SPACE_TIME + 2000),
        )
        .unwrap(),
        sp.write_entry(
            &ben.log,
            &ben.device.space,
            relationship::leave_ops(&ben.id()),
            Some(SPACE_TIME + 3000),
        )
        .unwrap(),
    ];
    (m, out)
}

type EntryId = [u8; 32];

#[test]
fn a_succession() {
    let a = ana();
    let ben = person("ben");
    let log = ana_with_phone_key(&a);
    let (mut m, mut written) = garden(&a, &log, &ben);
    let epoch0 = m.epoch.clone();
    for (id, _) in &written {
        assert!(m.space.validity().is_valid(id));
    }
    assert!(m.space.has_left(&ben.id()));

    // Ana's admin device starts epoch 1 after Ben left: a `rotate` that
    // carries epoch 0's key, wrapped to Ana alone, as `Space::rotate_entry`
    // writes it but for its random key.
    let epoch1 = EpochKey::from_bytes(fixed32("succession epoch 1 key"));
    let w1 = seal_as(
        "succession epoch 1 wrap ana",
        a.enc2.public_key(),
        epoch1.bytes(),
        SPACE_KEY_CONTEXT,
        &epoch1.id(),
    );
    let sp = &mut m.space;
    let rotated = SpaceEntryBuilder::new(
        sp.id(),
        &sp.heads(),
        log.id(),
        sp.head_of(&log, &a.admin.space),
        epoch1.id(),
    )
    .op(SpaceOp::rotate(&[&epoch0]))
    .wraps(std::slice::from_ref(&w1.sealed))
    .member_keys([cardinal_space::entry::key_mark(a.enc2.public_key())])
    .time(SPACE_TIME + 4000)
    .sign(&a.admin.space)
    .unwrap();
    let sealed4 = SealedEntry::seal(&rotated, &epoch1, Some(vec![w1.sealed.clone()])).unwrap();
    {
        let (mut twin, _) = garden(&a, &log, &ben);
        let (id, _, _) = twin
            .space
            .rotate_entry(
                &log,
                &a.admin.space,
                &[a.enc2.public_key()],
                vec![],
                Some(SPACE_TIME + 4000),
            )
            .unwrap();
        assert_eq!(ops_of(&twin.space, &id), ops_of_entry(&rotated));
    }
    sp.receive(SealedEntry::decode(&sealed4.encode()).unwrap(), &[&a.enc2])
        .unwrap();
    assert!(sp.validity().is_valid(&rotated.id()));
    assert_eq!(sp.current_epoch(), Some(epoch1.id()));
    written.push((rotated.id(), sealed4));

    // The folder deleted, so that a fresh start leaves it behind.
    let folder = cardinal_space::files::created_node(&written[1].0, 0);
    written.push(
        sp.write_entry(
            &log,
            &a.admin.space,
            vec![SpaceOp::delete(folder)],
            Some(SPACE_TIME + 5000),
        )
        .unwrap(),
    );

    // A `keep` by the admin device of the phone's message, reviewed.
    written.push(
        sp.write_keeps(
            &log,
            &a.admin.space,
            vec![SpaceOp::keep_as(a.phone.space_key(), &[written[0].0], true)],
            None,
        )
        .unwrap(),
    );
    assert!(sp.reviewed_keys(&log.id()).contains(&a.phone.space_key()));

    // The successor, as `make_successor` makes a fresh start: the cut is
    // the valid heads; the logs it is judged with, the heads of Ana's and
    // Ben's; its initial state the state at the cut, naming Ana alone,
    // without what was deleted there, one blob sealed with the convergence
    // secret of its first epoch; Ana as owner, and what only an admin's
    // say sets, set again.
    let cut = sp.heads();
    assert_eq!(cut, vec![written[5].0]);
    let logs: HashMap<[u8; 32], &IdentityLog> = [(log.id(), &log), (ben.id(), &ben.log)]
        .into_iter()
        .collect();
    let judged = cardinal_space::succession::judged_with(sp, &cut, |w| logs.get(w).copied());
    assert_eq!(judged.len(), 2);
    let states =
        cardinal_space::succession::pinned_states(&judged, |w| logs.get(w).copied()).unwrap();
    let full = sp.state_at(&cut, states, &[log.id()]).unwrap();
    let at_cut = full.without_deleted().unwrap();
    assert!(full.node(&folder).is_some() && at_cut.node(&folder).is_none());
    let epoch_t = EpochKey::from_bytes(fixed32("successor epoch key"));
    let wt = seal_as(
        "successor wrap ana",
        a.enc2.public_key(),
        epoch_t.bytes(),
        SPACE_KEY_CONTEXT,
        &epoch_t.id(),
    );
    let canonical = at_cut.canonical();
    let canonical_bytes = canonical.encode();
    let secret = ConvergenceSecret::from_epoch_key(epoch_t.bytes());
    let chunks = MemStore::new();
    let blob = cardinal_blob::encode_bytes(&canonical_bytes, &secret, &chunks).unwrap();
    assert_eq!(blob.levels, 0, "one chunk");
    let chunk = chunks.get(&blob.id).unwrap().unwrap();
    let from = Succession {
        succeeds: Some(sp.id()),
        initial_state: Some(blob.to_record()),
        cut: cut.clone(),
        judged_with: judged.clone(),
        fresh_start: true,
    };
    let initial = State::from_canonical(GROUP, &canonical).unwrap();
    let mut ops = vec![SpaceOp::add_member(log.id(), OWNER)];
    ops.extend(group::reassert_ops(sp, &initial));
    let carried = |n: &NodeId| initial.node(n).map(|n| n.kind);
    let start = SpaceOp::start_with(GROUP, draft_protocol(), &from);
    let tg = SpaceEntryBuilder::genesis(
        log.id(),
        cardinal_space::space::author_head(&log, &a.admin.space_key()),
        epoch_t.id(),
    )
    .op(start.clone())
    .ops(cardinal_space::state::as_written(
        GROUP,
        ops.clone(),
        carried,
    ))
    .wraps(std::slice::from_ref(&wt.sealed))
    .member_keys([cardinal_space::entry::key_mark(a.enc2.public_key())])
    .time(SPACE_TIME + 7000)
    .sign(&a.admin.space)
    .unwrap();
    let tsealed = SealedEntry::seal(&tg, &epoch_t, Some(vec![wt.sealed.clone()])).unwrap();
    let (theirs, _) = Space::create_successor(
        GROUP,
        &from,
        epoch_t.clone(),
        State::from_canonical(GROUP, &canonical).unwrap(),
        &log,
        &a.admin.space,
        &[a.enc2.public_key()],
        ops,
        Some(SPACE_TIME + 7000),
    )
    .unwrap();
    assert_eq!(ops_of(&theirs, &theirs.id()), ops_of_entry(&tg));

    // `succeed`, naming whom it leaves out as the service does: those the
    // space names that the successor does not.
    let left_out: Vec<[u8; 32]> = sp
        .validity()
        .identities()
        .into_iter()
        .filter(|w| *w != log.id())
        .collect();
    assert_eq!(left_out, vec![ben.id()]);
    let succeed = SpaceOp::succeed_naming(tg.id(), &left_out, tsealed.sealed_id());
    written.push(
        sp.write_entry(&log, &a.admin.space, vec![succeed], Some(SPACE_TIME + 7000))
            .unwrap(),
    );
    assert!(sp.validity().is_valid(&written[6].0));
    assert!(sp.ended());
    assert_eq!(sp.successor(), Some(tg.id()));

    let mut d = Doc::new(
        "succession.json",
        "a succession",
        "Ana's group, Garden club, from its genesis to its succession by a \
         fresh start ([spaces.md](../spec/spaces.md#succession)): the ops of \
         a succession, `start` with fields 3, 4, 6, 8 and 9 and `succeed`, \
         and those that come before one, `leave`, `rotate` and `keep`. Ana's \
         log is identity.json's, with its entry listing the phone's space \
         key; Ben's is made from `fixed(\"ben entropy\")` as a guardian's \
         persona is in [guardians.json](guardians.json), with his device's \
         space key listed after it. Every entry is a space entry of space \
         suite 1, given signed, by its id, and sealed as stored.",
    );
    d.heading(
        "The people",
        "Ben's identity: a root from `fixed(\"ben entropy\")`, his device \
         from the seed `fixed(\"ben device\")`, its proof `rnd = \
         fixed(\"ben device proof\")`, his encryption key from the seed \
         `fixed(\"ben encryption key\")`, wrapped as `ben wrap` and `ben \
         recovery wrap`, the genesis signed with `opt_rand` `fixed(\"ben \
         genesis signature\")`, and the listing `rnd = fixed(\"ben space key \
         listing signature\")`.",
    );
    d.hex("ana", "Ana's identity id", &log.id());
    d.record(
        "ana space key listing",
        "the phone's space key listing, as identity.json's \"A space key\"",
        &log.get(&log.heads()[0]).unwrap().signed().to_record(),
    );
    d.hex("ben", "Ben's identity id", &ben.id());
    for x in ben.log.dag().log_order() {
        let e = ben.log.get(x).unwrap();
        let name = if e.is_genesis() {
            "ben genesis"
        } else {
            "ben space key listing"
        };
        d.record(name, "the entry, signed", &e.signed().to_record());
    }
    d.value(
        "ben encryption key",
        "the hybrid key pair from the seed `fixed(\"ben encryption key\")`",
        &hybrid(ben.enc.public_key()),
    );
    d.hex(
        "ben space key",
        "his device's space key",
        &ben.device.space_key(),
    );

    let entry = |d: &mut Doc, sp: &Space, (id, sealed): &(EntryId, SealedEntry)| {
        let e = sp.entry(id).unwrap();
        d.record(
            "signed object",
            "what is sealed",
            &e.try_signed().unwrap().to_record(),
        );
        d.hex("entry id", "its id", id);
        d.record(
            "sealed entry",
            "as stored",
            &Record::decode(&sealed.encode()).unwrap(),
        );
    };
    let sp = &m.space;
    d.heading(
        "The genesis",
        "By Ana's admin device. Ops: `start` of the group profile (4), naming \
         the zero base and space suite 1; `add_member` of Ana as owner (3); \
         the conversation (relationship kind 1) named `Garden club`; \
         `add_member` of Ben as a writer (1); and Ben's member node (group \
         kind 11, `{1: Ben, 2: \"Ben\"}`). Epoch 0's key is \
         `fixed(\"succession epoch key\")`, wrapped to Ana's encryption key 2 \
         and to Ben's. Time 1765000000000 ms.",
    );
    d.input(
        "epoch 0 key",
        "epoch 0's key",
        "succession epoch key",
        epoch0.bytes(),
    );
    d.hex("epoch 0 id", "its id", &epoch0.id());
    for w in &m.wraps {
        d.sealing(w);
    }
    entry(&mut d, sp, &(sp.id(), m.sealed.clone()));
    d.heading(
        "A message",
        "By Ana's phone, signed by its space key: a message (kind 2) in the \
         conversation, `The seeds are in the shed`. Time 1765000001000 ms.",
    );
    entry(&mut d, sp, &written[0]);
    d.heading(
        "A folder",
        "By Ana's admin device: a folder (relationship kind 5) named `Old \
         plans` under the root. Time 1765000002000 ms.",
    );
    entry(&mut d, sp, &written[1]);
    d.heading(
        "Ben leaves",
        "By Ben's device: `leave` (op 4, no fields), and a `set` of field 1 \
         of his reach node to the empty list, as software leaves \
         ([spaces.md](../spec/spaces.md#members-and-roles)). Time \
         1765000003000 ms.",
    );
    d.record("op", "the `leave`", &ops_of(sp, &written[2].0)[0]);
    entry(&mut d, sp, &written[2]);
    d.heading(
        "A new epoch",
        "By Ana's admin device, after Ben left: `rotate` (op 5), carrying the \
         key of epoch 0, which it supersedes, `[{1: epoch 0 id, 2: epoch 0 \
         key}]`. It starts epoch 1, whose key `fixed(\"succession epoch 1 \
         key\")` it wraps to Ana alone. Its field 10 lists the first 8 bytes of \
         the fingerprint of the one key its writer knew of a member who has \
         not left, Ana's encryption key 2. Time 1765000004000 ms.",
    );
    d.input(
        "epoch 1 key",
        "epoch 1's key",
        "succession epoch 1 key",
        epoch1.bytes(),
    );
    d.hex("epoch 1 id", "its id", &epoch1.id());
    d.sealing(&w1);
    d.record("op", "the `rotate`", &ops_of(sp, &written[3].0)[0]);
    entry(&mut d, sp, &written[3]);
    d.heading(
        "The folder deleted",
        "By Ana's admin device, under epoch 1: `delete` of the folder. Time \
         1765000005000 ms.",
    );
    entry(&mut d, sp, &written[4]);
    d.heading(
        "A keep",
        "By Ana's admin device: `keep` (op 7) of the phone's space key, its \
         32 bytes as space suite 1 names a key, keeping the message the \
         phone wrote, and field 3 true: the person has reviewed the phone's \
         work here ([spaces.md](../spec/spaces.md#authors)). An entry of \
         keeps alone, as the service writes one, on every head, with no \
         time.",
    );
    d.record("op", "the `keep`", &ops_of(sp, &written[5].0)[0]);
    let left_out = SpaceOp::keep_reviewed(a.phone.space_key(), &[], &[written[0].0]);
    d.record(
        "op leaving out",
        "not in this group: the `keep` had Ana said \"Not me from here\" of \
         that message, which field 5 then names, keeping nothing (D347)",
        left_out.record(),
    );
    entry(&mut d, sp, &written[5]);

    d.heading(
        "The successor",
        "Ana's admin device succeeds the group by a fresh start \
         ([spaces.md](../spec/spaces.md#the-successor)). The cut is the \
         `keep`'s entry, the head. The state at the cut, judged with Ana's \
         log and Ben's as field 8 pins them, names Ana alone, so it leaves \
         out Ben's reach node; a fresh start leaves out the folder deleted \
         there. Its canonical encoding is one blob, here one chunk, sealed \
         with the convergence secret of the successor's first epoch, whose \
         key is `fixed(\"successor epoch key\")`, wrapped to Ana. The \
         genesis's ops: `start` of the group profile with field 3 the old \
         space's id, 4 the blob reference, 5 the protocol record, 6 the cut, \
         8 `[{1: identity id, 2: [heads]}]` for Ana and Ben, sorted by id, \
         and 9 true; `add_member` of Ana as owner; and a `set` of every field \
         of the conversation and of each member node carried that only an \
         admin's say sets, since a value carried counts for nothing \
         ([profiles.md](../spec/profiles.md#group)). Time 1765000007000 ms.",
    );
    d.record(
        "state at the cut",
        "the canonical state the successor starts from",
        &canonical,
    );
    d.hex(
        "convergence secret",
        "`derive(\"convergence\", successor epoch key)`",
        secret.as_bytes(),
    );
    d.hex("chunk", "the canonical state, encrypted as a chunk", &chunk);
    d.record(
        "initial state",
        "`start` field 4: `{1: chunk id, 2: chunk key, 3: size, 4: levels}`",
        &blob.to_record(),
    );
    d.input(
        "successor epoch key",
        "its first epoch's key",
        "successor epoch key",
        epoch_t.bytes(),
    );
    d.hex("successor epoch id", "its id", &epoch_t.id());
    d.sealing(&wt);
    d.record("start", "the `start`", start.record());
    d.record(
        "signed object",
        "what is sealed",
        &tg.try_signed().unwrap().to_record(),
    );
    d.hex("space id", "the successor's id", &tg.id());
    d.record(
        "sealed entry",
        "as stored",
        &Record::decode(&tsealed.encode()).unwrap(),
    );
    d.hex(
        "sealed id",
        "`BLAKE3` of its encoding",
        &tsealed.sealed_id(),
    );

    d.heading(
        "The succeed",
        "By Ana's admin device, after the cut, under epoch 1: `succeed` (op \
         8), naming the successor (field 1), Ben as left out (field 2), and \
         the sealed id of the successor's genesis (field 4). The group is \
         closed by it. Time 1765000007000 ms.",
    );
    d.record("op", "the `succeed`", &ops_of(sp, &written[6].0)[0]);
    entry(&mut d, sp, &written[6]);

    // read back: the group, from its sealed entries as a member holds them,
    // is ended and names the successor; the successor opens from its
    // sealed genesis and starts from the state its blob holds
    let v = d.check();
    let g = SealedEntry::decode(&v.bytes("The genesis", "sealed entry")).unwrap();
    let mut back = Space::open_genesis(&g, &[&a.enc2], Some(log.state())).unwrap();
    back.set_identity(ben.log.state());
    let hs = [
        "A message",
        "A folder",
        "Ben leaves",
        "A new epoch",
        "The folder deleted",
        "A keep",
        "The succeed",
    ];
    for h in hs {
        let s = SealedEntry::decode(&v.bytes(h, "sealed entry")).unwrap();
        back.receive(s, &[&a.enc2]).unwrap();
        let id = v.b32(h, "entry id");
        assert!(back.validity().is_valid(&id), "{h}");
        let e = back.entry(&id).unwrap();
        assert_eq!(
            e.try_signed().unwrap().encode(),
            v.bytes(h, "signed object"),
            "{h}"
        );
    }
    assert!(back.has_left(&v.b32("The people", "ben")));
    assert_eq!(
        back.current_epoch(),
        Some(v.bytes("A new epoch", "epoch 1 id")[..].try_into().unwrap())
    );
    assert!(back
        .reviewed_keys(&v.b32("The people", "ana"))
        .contains(&a.phone.space_key()));
    assert!(back.ended());
    let t_id = v.b32("The successor", "space id");
    assert_eq!(back.successor(), Some(t_id));
    let succeed = SpaceOp::from_record(Record::decode(&v.bytes("The succeed", "op")).unwrap());
    match succeed.body() {
        cardinal_space::entry::SpaceOpBody::Succeed { .. } => {}
        other => panic!("{other:?}"),
    }
    let ts = SealedEntry::decode(&v.bytes("The successor", "sealed entry")).unwrap();
    assert_eq!(ts.sealed_id(), v.b32("The successor", "sealed id"));
    assert_eq!(
        succeed.record().get(4).and_then(Value::as_bytes),
        Some(&ts.sealed_id()[..])
    );
    let mut t = Space::open_genesis(&ts, &[&a.enc2], Some(log.state())).unwrap();
    assert_eq!(t.id(), t_id);
    let s = t.succession().unwrap().clone();
    assert_eq!(s.succeeds, Some(v.b32("The genesis", "entry id")));
    assert_eq!(s.cut, vec![v.b32("A keep", "entry id")]);
    assert!(s.fresh_start);
    assert_eq!(s.judged_with, judged);
    let reference = cardinal_blob::BlobRef::from_record(s.initial_state.as_ref().unwrap()).unwrap();
    assert_eq!(
        reference.to_record().encode(),
        v.bytes("The successor", "initial state")
    );
    let chunk = v.bytes("The successor", "chunk");
    assert_eq!(&reference.id, blake3::hash(&chunk).as_bytes());
    let opened = cardinal_blob::convergent::decrypt(&reference.key, &chunk).unwrap();
    assert_eq!(opened, v.bytes("The successor", "state at the cut"));
    let secret = ConvergenceSecret::from_epoch_key(&v.b32("The successor", "successor epoch key"));
    assert_eq!(secret.key_of(&opened), reference.key);
    t.set_initial_state(State::from_canonical(GROUP, &Record::decode(&opened).unwrap()).unwrap());
    assert!(t.validity().is_valid(&t_id));
    assert_eq!(group::name(&t), NAME);
    let members = group::members(&t);
    assert_eq!(members.len(), 1);
    assert_eq!(members[0].identity, v.b32("The people", "ana"));
    assert!(t.state().node(&folder).is_none());
    assert_eq!(
        t.state()
            .node(&cardinal_space::files::created_node(
                &v.b32("A message", "entry id"),
                0
            ))
            .map(|n| n.deleted),
        Some(false)
    );
}

/// The ops of an entry, as its record holds them.
fn ops_of_entry(e: &cardinal_space::SpaceEntry) -> Vec<Record> {
    e.ops().iter().map(|o| o.record().clone()).collect()
}
