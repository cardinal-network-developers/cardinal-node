//! D164 (`profiles.md#people-seen`): the people seen are kept in the
//! journal (D235), and what a device kept in its own file moves there.

use super::*;
use crate::config::Config;
use crate::setup;
use cardinal_space::entry::NodeKind;

const PERSON_SEEN: u64 = cardinal_space::journal::PERSON_SEEN;

fn person() -> (tempfile::TempDir, Paths, Core) {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::at(dir.path());
    let p = setup::prepare(&paths).unwrap();
    setup::install(&paths, p, &Config::default(), "Me").unwrap();
    let keys = Arc::new(Keys::load_or_create(&paths.device_key()).unwrap());
    let core = Core::load(&paths, keys).unwrap();
    (dir, paths, core)
}

/// How many entries the journal holds.
fn entries(core: &Core) -> usize {
    let acc = core.journal_id().unwrap();
    core.spaces[&acc]
        .space
        .as_ref()
        .unwrap()
        .dag()
        .log_order()
        .len()
}

/// The identities the journal keeps a person seen node for.
fn kept(core: &Core) -> Vec<[u8; 32]> {
    let acc = core.journal_id().unwrap();
    let st = core.spaces[&acc].space.as_ref().unwrap().state();
    let mut out: Vec<[u8; 32]> = st
        .children(&cardinal_space::ROOT)
        .into_iter()
        .filter(|n| n.kind == NodeKind::Uint(PERSON_SEEN) && !n.deleted)
        .filter_map(|n| n.field(1)?.as_bytes()?.try_into().ok())
        .collect();
    out.sort();
    out
}

fn identity_of(core: &Core) -> ([u8; 32], Vec<Vec<u8>>) {
    let ident = core.identity.as_ref().unwrap();
    (ident.id(), ident.all_entries())
}

/// A name heard in a hello, and the members of a group made here, are
/// kept in the journal; never the person's own identity. Seeing them again
/// the same day writes nothing, nor does more written in the group.
#[test]
fn the_people_seen_are_kept_in_the_journal_and_nothing_twice() {
    let (_a, _ap, mut ana) = person();
    let (_b, _bp, bo) = person();
    let (_c, _cp, cy) = person();
    let me = identity_of(&ana).0;
    let (bo_id, bo_log) = identity_of(&bo);
    let (cy_id, cy_log) = identity_of(&cy);
    ana.ingest_other(bo_id, &bo_log).unwrap();
    ana.ingest_other(cy_id, &cy_log).unwrap();
    let dee = [0xdd; 32];
    ana.saw_self_name(&dee, "Dee", Heard::Hello);
    assert_eq!(kept(&ana), [dee]);
    let n = entries(&ana);
    ana.saw_self_name(&dee, "Dee", Heard::Hello);
    assert_eq!(entries(&ana), n, "the same name, the same day: nothing");
    ana.saw_self_name(&me, "Me", Heard::Hello);
    assert_eq!(kept(&ana), [dee], "never the person's own");
    let g = ana
        .create_group(
            "Choir",
            "Ana",
            &[(bo_id, "Bo".into()), (cy_id, "Cy".into())],
        )
        .unwrap();
    let mut want = vec![dee, bo_id, cy_id];
    want.sort();
    assert_eq!(kept(&ana), want, "the members, not the person");
    let mut seen = ana.people_seen();
    seen.sort();
    assert_eq!(seen, want);
    let n = entries(&ana);
    let op = SpaceOp::create(
        NodeKind::Uint(999),
        cardinal_space::ROOT,
        "more",
        cardinal_encoding::Record::new(),
    );
    ana.write_entry(&g, vec![op]).unwrap();
    assert_eq!(entries(&ana), n, "more in the group: nothing kept again");
    // nor on a restart
    let again = Core::load(&_ap, ana.keys.clone()).unwrap();
    assert_eq!(entries(&again), n, "a restart keeps nothing again");
    assert_eq!(again.past_names(&dee).len(), 1);
}

/// What the device's own file `names-seen` held is kept in the journal on
/// the first start, with when each name was first seen and how, and the
/// file is gone; a name it took from the account's contact record is not
/// one it saw.
#[test]
fn the_names_a_device_kept_itself_move_into_the_journal() {
    use cardinal_encoding::{Record, Value};
    let (_dir, paths, core) = person();
    let keys = core.keys.clone();
    drop(core);
    let dee = [0xdd; 32];
    let rel = [0x77; 32];
    let name = |n: &str, t: u64, how: u64, space: Option<[u8; 32]>| {
        Value::from(
            Record::new()
                .with(1, n)
                .with(2, t)
                .with(3, how)
                .with_opt(4, space),
        )
    };
    let file = Record::new().with(
        1,
        Value::list([Value::from(Record::new().with(1, dee).with(
            2,
            Value::list([
                name("Dee", 1_000, 1, None),
                name("Dee D", 2_000, 2, Some(rel)),
                name("Dee C", 3_000, 3, Some(rel)),
            ]),
        ))]),
    );
    crate::paths::write_private(&paths.names_seen(), &file.encode(), 0o600).unwrap();
    let core = Core::load(&paths, keys.clone()).unwrap();
    assert!(!paths.names_seen().exists(), "the file is used no more");
    assert_eq!(kept(&core), [dee]);
    let past = core.past_names(&dee);
    let said: Vec<(&str, u64, Heard)> = past
        .iter()
        .map(|s| (s.name.as_str(), s.first_seen_ms, s.heard))
        .collect();
    assert_eq!(
        said,
        [
            ("Dee", 1_000, Heard::Hello),
            ("Dee D", 2_000, Heard::Invitation),
        ]
    );
    let n = entries(&core);
    drop(core);
    let again = Core::load(&paths, keys).unwrap();
    assert_eq!(entries(&again), n, "moved once");
}

/// A group only offered to this person is not one they hold: its members
/// are not kept as seen, and nothing is written in the journal for it.
#[test]
fn a_group_only_offered_keeps_nobody() {
    let (_a, _ap, mut ana) = person();
    let (_c, _cp, mut cy) = person();
    let (_d, _dp, dee) = person();
    let (ana_id, ana_log) = identity_of(&ana);
    let (cy_id, cy_log) = identity_of(&cy);
    let (dee_id, dee_log) = identity_of(&dee);
    cy.ingest_other(ana_id, &ana_log).unwrap();
    cy.ingest_other(dee_id, &dee_log).unwrap();
    ana.ingest_other(cy_id, &cy_log).unwrap();
    ana.ingest_other(dee_id, &dee_log).unwrap();
    let g = cy
        .create_group(
            "Choir",
            "Cy",
            &[(ana_id, "Ana".into()), (dee_id, "Dee".into())],
        )
        .unwrap();
    let sp = cy.spaces[&g].space.as_ref().unwrap();
    let sealed: Vec<Vec<u8>> = sp
        .dag()
        .log_order()
        .iter()
        .map(|e| sp.sealed(e).unwrap().encode())
        .collect();
    let n = entries(&ana);
    ana.ingest_space(g, &sealed).unwrap();
    assert!(!ana.is_joined(&g));
    assert!(kept(&ana).is_empty(), "an offer keeps nobody");
    assert_eq!(entries(&ana), n, "an offer writes nothing in the journal");
}

/// The people seen of one person, as the journal reads them.
fn seen_of(core: &Core, who: &[u8; 32]) -> Option<cardinal_space::journal::PersonSeen> {
    let acc = core.journal_id().unwrap();
    let st = core.spaces[&acc].space.as_ref().unwrap().state();
    cardinal_space::journal::people_seen(st).remove(who)
}

/// D164, amended 2026-12-12: last seen moves when something they wrote
/// arrives, here an entry of theirs in a group the person is in; not when
/// the group is made or merely changes, and not twice in a day.
#[test]
fn an_entry_of_theirs_in_a_group_moves_last_seen() {
    let (_a, _ap, mut ana) = person();
    let (_b, _bp, mut bo) = person();
    let (ana_id, ana_log) = identity_of(&ana);
    let (bo_id, bo_log) = identity_of(&bo);
    ana.ingest_other(bo_id, &bo_log).unwrap();
    bo.ingest_other(ana_id, &ana_log).unwrap();
    // seen long ago
    let acc = ana.journal_id().unwrap();
    let long_ago = 1_000;
    let st = ana.spaces[&acc].space.as_ref().unwrap().state();
    let old = cardinal_space::journal::Sighting {
        identity: bo_id,
        first_seen: long_ago,
        last_seen: long_ago,
        seen_now: false,
        names: Vec::new(),
        groups: Vec::new(),
    };
    for ops in cardinal_space::journal::seen_entries(st, &[old], long_ago, 96 * 1024) {
        ana.write_entry(&acc, ops).unwrap();
    }
    let g = ana
        .create_group("Choir", "Ana", &[(bo_id, "Bo".into())])
        .unwrap();
    let seen = seen_of(&ana, &bo_id).unwrap();
    assert_eq!(
        (seen.first_seen, seen.last_seen),
        (long_ago, long_ago),
        "a group made with him is not something he wrote"
    );
    assert_eq!(seen.groups.len(), 1);
    // Ana writes there herself: nothing of his arrived
    let op = SpaceOp::create(
        NodeKind::Uint(999),
        cardinal_space::ROOT,
        "mine",
        cardinal_encoding::Record::new(),
    );
    let (_, mine) = ana.write_entry(&g, vec![op]).unwrap();
    assert_eq!(seen_of(&ana, &bo_id).unwrap().last_seen, long_ago);
    // Bo takes the group and writes in it; his entry reaches Ana
    let sp = ana.spaces[&g].space.as_ref().unwrap();
    let all: Vec<Vec<u8>> = sp
        .dag()
        .log_order()
        .iter()
        .map(|e| sp.sealed(e).unwrap().encode())
        .collect();
    bo.ingest_space(g, &all).unwrap();
    let _ = mine;
    let said = |bo: &mut Core, name: &str| {
        let op = SpaceOp::create(
            NodeKind::Uint(999),
            cardinal_space::ROOT,
            name,
            cardinal_encoding::Record::new(),
        );
        bo.write_entry(&g, vec![op]).unwrap().1
    };
    let his = said(&mut bo, "his");
    let before = now_ms();
    ana.ingest_space(g, &[his]).unwrap();
    let seen = seen_of(&ana, &bo_id).unwrap();
    assert_eq!(seen.first_seen, long_ago, "first seen is written once");
    assert!(seen.last_seen >= before, "{seen:?}");
    // another of his the same day: nothing written
    let n = entries(&ana);
    let again = said(&mut bo, "again");
    ana.ingest_space(g, &[again]).unwrap();
    assert_eq!(entries(&ana), n, "last seen once a day");
}
