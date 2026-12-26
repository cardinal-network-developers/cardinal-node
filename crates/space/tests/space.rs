//! End-to-end tests of a personal files space and account space across a
//! person's devices.

use cardinal_crypto::{HybridKeyPair, RecoveryPhrase};
use cardinal_encoding::{Record, Value};
use cardinal_identity::{Created, DeviceKeys, IdentityLog, Power};
use cardinal_space::account::{self, Retention};
use cardinal_space::files::{self, Content, FileKind, Files};
use cardinal_space::{journal, relationship};
use cardinal_space::{NodeKind, Profile, SealedEntry, Space, SpaceOp, ROOT};

struct Person {
    log: IdentityLog,
    enc: HybridKeyPair,
    devices: Vec<DeviceKeys>,
}

fn person(n: u8, extra_devices: usize) -> Person {
    let d0 = DeviceKeys::generate();
    let Created {
        mut log,
        encryption,
        ..
    } = IdentityLog::create_with(
        RecoveryPhrase::from_entropy(&[n; 32]),
        &d0,
        HybridKeyPair::generate(),
    )
    .unwrap();
    let mut devices = vec![d0];
    for _ in 0..extra_devices {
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
    Person {
        log,
        enc: encryption,
        devices,
    }
}

fn sync(from: &Space, to: &mut Space, keys: &HybridKeyPair) {
    let mut ids: Vec<_> = from.dag().log_order().to_vec();
    ids.reverse(); // worst order: children before parents
    for id in ids {
        if !to.dag().contains(&id) {
            to.receive(from.sealed(&id).unwrap().clone(), &[keys])
                .unwrap();
        }
    }
}

fn file(content: &[u8]) -> Content {
    Content::Inline(content.to_vec())
}

#[test]
fn files_space_across_two_devices() {
    let p = person(1, 1);
    let (d0, d1) = (&p.devices[0], &p.devices[1]);
    let (mut a, genesis) = Space::create(
        Profile::FILES,
        &p.log,
        &d0.space,
        &[p.enc.public_key()],
        Some(1),
    )
    .unwrap();
    // the second device opens the space from the sealed genesis
    let enc1 = p.log.open_encryption_key(d1).unwrap();
    let genesis = SealedEntry::decode(&genesis.encode()).unwrap();
    let mut b = Space::open_genesis(&genesis, &[&enc1], Some(p.log.state())).unwrap();
    assert_eq!(b.id(), a.id());

    // device 0 creates docs/notes.txt in one entry
    let s = a
        .write(
            &p.log,
            &d0.space,
            vec![
                files::create_folder(ROOT, "docs"),
                SpaceOp::create(
                    cardinal_space::NodeKind::Uint(files::FILE),
                    [5; 16],
                    "never",
                    Default::default(),
                ),
            ],
            Some(2),
        )
        .unwrap();
    let _ = s;
    // that entry named a node that does not exist: valid, but not accepted
    let last = *a.dag().log_order().last().unwrap();
    assert!(a.validity().is_valid(&last));
    assert!(!a.state().is_accepted(&last));
    // now properly
    a.write(
        &p.log,
        &d0.space,
        vec![files::create_folder(ROOT, "docs")],
        Some(3),
    )
    .unwrap();
    let docs_entry = *a.dag().log_order().last().unwrap();
    let docs = files::created_node(&docs_entry, 0);
    a.write(
        &p.log,
        &d0.space,
        vec![files::create_file(
            docs,
            "notes.txt",
            &file(b"v1"),
            0o644,
            Some(10),
        )],
        Some(4),
    )
    .unwrap();
    let notes = files::created_node(a.dag().log_order().last().unwrap(), 0);
    // every entry so far was applied as it came, the genesis too
    assert_eq!(a.stats().recomputed, 0, "{:?}", a.stats());

    sync(&a, &mut b, &enc1);
    assert_eq!(b.state().canonical(), a.state().canonical());

    // concurrent edits: a conflict, shown as a conflict copy
    a.write(
        &p.log,
        &d0.space,
        vec![files::set_content(notes, &file(b"from a"))],
        Some(5),
    )
    .unwrap();
    b.write(
        &p.log,
        &d1.space,
        vec![files::set_content(notes, &file(b"from b"))],
        Some(6),
    )
    .unwrap();
    sync(&a, &mut b, &enc1);
    sync(&b, &mut a, &p.enc);
    assert_eq!(b.state().canonical(), a.state().canonical());
    let fa = Files::new(&a);
    let versions = fa.content(&notes);
    assert_eq!(versions.len(), 2);
    let listing = fa.list_path("/docs").unwrap();
    assert_eq!(listing.len(), 2, "{listing:?}");
    let copy = listing
        .iter()
        .find(|e| e.conflict_version.is_some())
        .unwrap();
    assert!(copy.name.starts_with("notes (conflict, "), "{}", copy.name);
    assert!(copy.name.ends_with(").txt"));
    let main = fa.resolve("docs/notes.txt").unwrap();
    assert_eq!(main.node, notes);
    let st = fa.stat(&notes).unwrap();
    assert_eq!(
        (st.kind, st.versions, st.mode),
        (FileKind::File, 2, Some(0o644))
    );
    // the main version is the one last in log order
    assert!(a.dag().before(&versions[0].entry, &versions[1].entry));
    assert_eq!(st.size, versions[1].content.as_ref().map(|c| c.size()));
    let devices: Vec<_> = versions.iter().map(|v| v.device).collect();
    assert!(devices.contains(&d0.key()) && devices.contains(&d1.key()));
    drop(fa);

    // editing the main file settles the conflict
    a.write(
        &p.log,
        &d0.space,
        vec![files::set_content(notes, &file(b"merged"))],
        Some(7),
    )
    .unwrap();
    let fa = Files::new(&a);
    assert_eq!(fa.content(&notes).len(), 1);
    assert_eq!(fa.list_path("docs").unwrap().len(), 1);
    assert_eq!(fa.history(&notes).len(), 4);
    drop(fa);

    // a move that would make a cycle is skipped
    a.write(
        &p.log,
        &d0.space,
        vec![
            files::create_folder(docs, "inner"),
            SpaceOp::mv(docs, files::created_node(&[0; 32], 0), "x"),
        ],
        None,
    )
    .unwrap();
    let e = *a.dag().log_order().last().unwrap();
    assert!(
        !a.state().is_accepted(&e),
        "names a node that does not exist"
    );
    a.write(
        &p.log,
        &d0.space,
        vec![files::create_folder(docs, "inner")],
        None,
    )
    .unwrap();
    let inner = files::created_node(a.dag().log_order().last().unwrap(), 0);
    a.write(
        &p.log,
        &d0.space,
        vec![SpaceOp::mv(docs, inner, "docs")],
        None,
    )
    .unwrap();
    assert_eq!(a.state().node(&docs).unwrap().parent, ROOT);

    // delete yields to concurrent work: b edits while a deletes the folder
    sync(&a, &mut b, &enc1);
    a.write(&p.log, &d0.space, vec![SpaceOp::delete(docs)], None)
        .unwrap();
    b.write(
        &p.log,
        &d1.space,
        vec![files::set_content(notes, &file(b"still editing"))],
        None,
    )
    .unwrap();
    sync(&a, &mut b, &enc1);
    sync(&b, &mut a, &p.enc);
    assert_eq!(b.state().canonical(), a.state().canonical());
    let st = a.state();
    assert!(!st.node(&docs).unwrap().deleted && st.node(&docs).unwrap().delete_conflict);
    assert!(!st.node(&notes).unwrap().deleted, "touched concurrently");
    assert!(st.node(&inner).unwrap().deleted, "not touched");
    assert_eq!(st.conflicts().len(), 1);

    // an uncontested delete, then restore
    a.write(&p.log, &d0.space, vec![SpaceOp::delete(docs)], None)
        .unwrap();
    assert!(a.state().node(&notes).unwrap().deleted);
    assert!(Files::new(&a).list(&ROOT).is_empty());
    a.write(&p.log, &d0.space, vec![SpaceOp::restore(docs)], None)
        .unwrap();
    assert!(!a.state().node(&notes).unwrap().deleted);
    assert_eq!(Files::new(&a).list(&ROOT).len(), 1);

    // a full recomputation gives the same state as incremental updates
    let full = cardinal_space::State::compute(Profile::FILES, a.dag(), &a.validity().valid);
    assert_eq!(full.canonical(), a.state().canonical());
    assert_eq!(full.root_hash(), a.state().root_hash());
}

#[test]
fn removed_device_and_rotation() {
    let mut p = person(2, 1);
    let copy = |d: &DeviceKeys| DeviceKeys {
        signing: cardinal_crypto::DeviceKey::from_seed(&d.signing.seed()),
        space: cardinal_crypto::SigningKey::from_seed(&d.space.seed()),
        link: HybridKeyPair::from_secret_bytes(&d.link.secret_bytes()),
    };
    let (d0, d1) = (copy(&p.devices[0]), copy(&p.devices[1]));
    let (mut a, _) = Space::create(
        Profile::FILES,
        &p.log,
        &d0.space,
        &[p.enc.public_key()],
        None,
    )
    .unwrap();
    a.write(
        &p.log,
        &d1.space,
        vec![files::create_folder(ROOT, "x")],
        None,
    )
    .unwrap();
    let by_d1 = *a.dag().log_order().last().unwrap();
    assert!(a.validity().is_valid(&by_d1));
    assert!(a.has_unwitnessed(&d1.key()));
    assert!(!a.has_unwitnessed(&d0.key()));
    let epoch0 = a.current_epoch().unwrap();

    // the device is removed and the identity key rotated
    p.log.remove_key(&d0.signing, &d1.key()).unwrap();
    let new_enc = HybridKeyPair::generate();
    p.log
        .set_encryption_key(&d0.signing, &new_enc, std::slice::from_ref(&p.enc))
        .unwrap();
    p.enc = new_enc;
    a.set_identity(p.log.state());
    // d1's entry was not witnessed by another device before the removal
    assert!(!a.validity().is_valid(&by_d1));
    assert!(a.validity().unwitnessed.contains(&by_d1));
    assert_eq!(a.unwitnessed_by(&d1.key()), 1);
    // a keep op by an honest device keeps it
    a.write(
        &p.log,
        &d0.space,
        vec![SpaceOp::keep(d1.space_key(), &[by_d1])],
        None,
    )
    .unwrap();
    assert!(a.validity().is_valid(&by_d1));

    // the current epoch is not one the new identity key received
    assert!(!a.epoch_wrapped_for(&p.enc));

    // rotation wraps the new epoch to the new identity key only, and
    // carries the old epoch's key
    let (sealed, key) = a
        .rotate(&p.log, &d0.space, &[p.enc.public_key()], vec![], None)
        .unwrap();
    assert_eq!(a.current_epoch(), Some(key.id()));
    assert_ne!(key.id(), epoch0);
    assert!(a.epoch_wrapped_for(&p.enc));
    let mut fresh = cardinal_space::Keyring::new();
    assert!(sealed.open(&fresh, &[&d1.link]).is_err());
    let (e, k) = sealed.open(&fresh, &[&p.enc]).unwrap();
    assert_eq!(k, key);
    fresh.add(k);
    assert!(e.starts_epoch());

    // after removal the device's new writes do not count
    let late = a
        .write(
            &p.log,
            &d1.space,
            vec![files::create_folder(ROOT, "late")],
            None,
        )
        .unwrap();
    let _ = late;
    let last = *a.dag().log_order().last().unwrap();
    assert!(!a.validity().is_valid(&last));
}

/// D68 (`profiles.md#account`, kind 2). A space record no longer holds an
/// answer about hosts: field 5, where an earlier version kept one, is not
/// a field of it. A record that has it reads as any other, and a refusal
/// written beside it changes nothing about the space.
#[test]
fn an_answer_an_earlier_version_kept_in_the_account_is_not_read() {
    use cardinal_space::account::{Regard, REFUSED};
    let p = person(5, 1);
    let d0 = &p.devices[0];
    let (mut acct, _) = Space::create(
        Profile::ACCOUNT,
        &p.log,
        &d0.space,
        &[p.enc.public_key()],
        None,
    )
    .unwrap();
    let (club, choir, cy) = ([1u8; 32], [2u8; 32], [3u8; 32]);
    let old = |space: [u8; 32], name: &str, yes: bool| {
        let record = Record::new().with(1, space).with(2, name).with(5, yes);
        SpaceOp::create(NodeKind::Uint(account::SPACE), ROOT, name, record)
    };
    let ops = vec![
        account::create_contact(&cy, "Cy", &[7; 32], Regard::default()),
        old(club, "Garden club", true),
        old(choir, "Choir", false),
        account::create_space(&[9; 32], "Band"),
    ];
    let (made, _) = acct.write_entry(&p.log, &d0.space, ops, None).unwrap();
    let refuse = account::set_field(files::created_node(&made, 0), REFUSED, true);
    acct.write(&p.log, &d0.space, vec![refuse], None).unwrap();
    let mut read: Vec<(String, bool)> = account::spaces(acct.state())
        .into_iter()
        .map(|s| (s.name, s.declined))
        .collect();
    read.sort();
    let names = ["Band", "Choir", "Garden club"];
    assert_eq!(read, names.map(|n| (n.to_owned(), false)));
}

#[test]
fn account_space_devices_and_placements() {
    let p = person(3, 1);
    let d0 = &p.devices[0];
    let (mut acct, _) = Space::create(
        Profile::ACCOUNT,
        &p.log,
        &d0.space,
        &[p.enc.public_key()],
        None,
    )
    .unwrap();
    let files_space = [9u8; 32];
    acct.write(
        &p.log,
        &d0.space,
        vec![
            account::create_device(&d0.key(), "laptop", false, false),
            account::create_device(&p.devices[1].key(), "server", true, true),
            account::create_space(&files_space, "Documents"),
        ],
        None,
    )
    .unwrap();
    let e = *acct.dag().log_order().last().unwrap();
    let space_node = files::created_node(&e, 2);
    acct.write(
        &p.log,
        &d0.space,
        vec![account::create_placement(
            space_node,
            &d0.key(),
            Retention::OnDemand,
            Some("~/Cardinal"),
            false,
        )],
        None,
    )
    .unwrap();
    let devs = account::devices(acct.state());
    assert_eq!(devs.len(), 2);
    assert_eq!(
        account::device_name(acct.state(), &p.devices[1].key()).as_deref(),
        Some("server")
    );
    let spaces = account::spaces(acct.state());
    assert_eq!(spaces.len(), 1);
    assert_eq!(spaces[0].space, files_space);
    assert_eq!(spaces[0].placements[0].retention, Retention::OnDemand);
    assert_eq!(spaces[0].placements[0].path.as_deref(), Some("~/Cardinal"));
    // A placement means something under a space node. One under the root
    // is in the state like any node, and is nobody's placement; so is a
    // device under a space node, a space under a device, and a node of a
    // kind the account has no table for (`state.md#operations`).
    let before = cardinal_encoding::Value::as_list(acct.state().canonical().get(1).unwrap())
        .unwrap()
        .len();
    let device_node = devs[0].node;
    let odd = vec![
        account::create_placement(ROOT, &d0.key(), Retention::Full, None, false),
        account::create_device(&[7; 32], "nowhere", false, false),
        account::create_space(&[8; 32], "under a device"),
        SpaceOp::create(
            NodeKind::Uint(77),
            ROOT,
            "new",
            cardinal_encoding::Record::new(),
        ),
    ];
    let odd: Vec<SpaceOp> = odd
        .into_iter()
        .zip([ROOT, space_node, device_node, ROOT])
        .map(|(op, parent)| match op.body() {
            cardinal_space::SpaceOpBody::Create {
                kind, name, fields, ..
            } => SpaceOp::create(*kind, parent, name, fields.clone()),
            _ => unreachable!(),
        })
        .collect();
    let (odd_entry, _) = acct.write_entry(&p.log, &d0.space, odd, None).unwrap();
    assert!(acct.state().is_accepted(&odd_entry));
    let after = cardinal_encoding::Value::as_list(acct.state().canonical().get(1).unwrap())
        .unwrap()
        .len();
    assert_eq!(after, before + 4, "kept, and in the canonical state");
    // and none of it is shown
    assert_eq!(account::devices(acct.state()).len(), 2);
    let spaces = account::spaces(acct.state());
    assert_eq!(spaces.len(), 1);
    assert_eq!(spaces[0].placements.len(), 1);
    assert_eq!(spaces[0].placements[0].retention, Retention::OnDemand);

    // History for a number of days says how many (field 5); one that does
    // not is malformed, and no placement (D85).
    acct.write(
        &p.log,
        &d0.space,
        vec![
            account::create_placement_keeping(
                space_node,
                &p.devices[1].key(),
                Retention::HistoryFor,
                Some(30),
                None,
                false,
            ),
            account::create_placement(space_node, &[5; 32], Retention::HistoryFor, None, false),
        ],
        None,
    )
    .unwrap();
    let spaces = account::spaces(acct.state());
    assert_eq!(spaces[0].placements.len(), 2, "{:?}", spaces[0].placements);
    let server = spaces[0]
        .placements
        .iter()
        .find(|x| x.device == p.devices[1].key())
        .unwrap();
    assert_eq!(server.retention, Retention::HistoryFor);
    assert_eq!(server.days, Some(30));
    assert!(server.retention.keeps_all_current());
    assert!(!Retention::OnDemand.keeps_all_current());
    assert!(spaces[0].placements.iter().all(|x| x.device != [5; 32]));
}

#[test]
fn a_node_of_any_kind_anywhere_is_kept_and_not_shown() {
    // `state.md#operations`: a `create` is accepted whatever its kind and
    // wherever it puts the node. A node of a kind a device does not know,
    // or in a place where its kind means nothing, is in the state and in
    // the canonical state, and software does not show it. Whatever maps a
    // space to a folder steps over it, at any depth.
    use cardinal_encoding::{Record, Value};
    let p = person(24, 0);
    let d0 = &p.devices[0];
    let (mut a, genesis) = Space::create(
        Profile::FILES,
        &p.log,
        &d0.space,
        &[p.enc.public_key()],
        None,
    )
    .unwrap();
    let write = |a: &mut Space, ops: Vec<SpaceOp>| {
        let (id, _) = a.write_entry(&p.log, &d0.space, ops, None).unwrap();
        assert!(a.validity().is_valid(&id));
        assert!(a.state().is_accepted(&id), "not accepted for state");
        id
    };
    let made = files::created_node;
    let e = write(
        &mut a,
        vec![
            files::create_folder(ROOT, "docs"),
            files::create_file(ROOT, "notes.txt", &file(b"plain"), 0o644, None),
        ],
    );
    let (docs, notes) = (made(&e, 0), made(&e, 1));
    let inside = write(
        &mut a,
        vec![files::create_file(docs, "a.txt", &file(b"a"), 0o644, None)],
    );
    let a_txt = made(&inside, 0);
    // what this build has no meaning for
    let content = Record::new().with(files::FILE_CONTENT, file(b"new").to_value());
    let e = write(
        &mut a,
        vec![
            // a kind it does not know, at the top and in a folder
            SpaceOp::create(NodeKind::Uint(77), ROOT, "seventy-seven", content.clone()),
            SpaceOp::create(NodeKind::Uint(77), docs, "in docs", Record::new()),
            SpaceOp::create(NodeKind::Named([5; 32]), ROOT, "named", Record::new()),
            // kinds it knows, where they mean nothing: in a file
            files::create_file(notes, "file in a file", &file(b"x"), 0o644, None),
            files::create_folder(notes, "folder in a file"),
        ],
    );
    let (unknown, in_docs, in_file, folder_in_file) =
        (made(&e, 0), made(&e, 1), made(&e, 3), made(&e, 4));
    // and beneath those, to any depth
    let e = write(
        &mut a,
        vec![
            files::create_folder(unknown, "under the unknown"),
            files::create_file(folder_in_file, "deep.txt", &file(b"deep"), 0o644, None),
            files::create_folder(folder_in_file, "deeper"),
        ],
    );
    let (under_unknown, deep, deeper) = (made(&e, 0), made(&e, 1), made(&e, 2));
    let e = write(
        &mut a,
        vec![files::create_file(
            deeper,
            "deepest.txt",
            &file(b"d"),
            0o644,
            None,
        )],
    );
    let deepest = made(&e, 0);

    // All of it is in the state and the canonical state.
    let records = |s: &Space| {
        let c = s.state().canonical();
        Value::as_list(c.get(1).unwrap()).unwrap().len()
    };
    assert_eq!(records(&a), 12);
    for odd in [
        unknown,
        in_docs,
        in_file,
        folder_in_file,
        under_unknown,
        deep,
        deeper,
        deepest,
    ] {
        assert!(a.state().node(&odd).is_some());
    }
    // The folder shows what it showed before.
    let names = |s: &Space, path: &str| -> Option<Vec<String>> {
        let list = Files::new(s).list_path(path)?;
        Some(list.into_iter().map(|e| e.name).collect())
    };
    assert_eq!(names(&a, "").unwrap(), ["docs", "notes.txt"]);
    assert_eq!(names(&a, "docs").unwrap(), ["a.txt"]);
    let f = Files::new(&a);
    for shown in [docs, notes, a_txt] {
        assert!(f.shows(&shown) && f.belongs(&shown));
    }
    for odd in [
        unknown,
        in_docs,
        in_file,
        folder_in_file,
        under_unknown,
        deep,
        deeper,
        deepest,
    ] {
        assert!(!f.shows(&odd) && !f.belongs(&odd));
        assert!(f.list(&odd).is_empty(), "something is listed in it");
    }
    // nothing is reached through a file, by any path
    assert!(f.resolve("notes.txt/file in a file").is_none());
    assert!(f.resolve("notes.txt/folder in a file/deep.txt").is_none());
    assert!(f.resolve("seventy-seven").is_none());
    assert_eq!(f.list_path("notes.txt").unwrap(), []);
    drop(f);

    // A move is accepted wherever it puts a node, too. A folder moved into
    // a file is not shown, with everything in it; moved back, it is.
    write(&mut a, vec![SpaceOp::mv(docs, notes, "docs")]);
    assert_eq!(names(&a, "").unwrap(), ["notes.txt"]);
    let f = Files::new(&a);
    assert!(!f.shows(&docs) && !f.shows(&a_txt));
    assert!(f.resolve("notes.txt/docs/a.txt").is_none());
    drop(f);
    write(&mut a, vec![SpaceOp::mv(docs, ROOT, "docs")]);
    assert_eq!(names(&a, "docs").unwrap(), ["a.txt"]);
    // and something shown can be moved out of where it meant nothing
    write(&mut a, vec![SpaceOp::mv(deep, docs, "deep.txt")]);
    assert_eq!(names(&a, "docs").unwrap(), ["a.txt", "deep.txt"]);
    assert_eq!(records(&a), 12);

    // A device that takes it all at once computes the same state, and one
    // that works it out from scratch does too.
    let mut b = Space::open_genesis(&genesis, &[&p.enc], Some(p.log.state())).unwrap();
    sync(&a, &mut b, &p.enc);
    assert_eq!(b.state().canonical(), a.state().canonical());
    let full = cardinal_space::State::compute(Profile::FILES, a.dag(), &a.validity().valid);
    assert_eq!(full.canonical(), a.state().canonical());
    assert_eq!(names(&b, "docs").unwrap(), ["a.txt", "deep.txt"]);

    // An op the profile does not define is another matter: nobody can
    // apply an op they do not know, and the entry stays out of the state.
    let unknown_op = SpaceOp::from_record(Record::new().with(0, 40u32));
    let (id, _) = a
        .write_entry(&p.log, &d0.space, vec![unknown_op], None)
        .unwrap();
    assert!(a.validity().is_valid(&id) && !a.state().is_accepted(&id));
}

#[test]
fn types_cross_threads() {
    fn send_sync<T: Send + Sync>() {}
    send_sync::<Space>();
    send_sync::<IdentityLog>();
    send_sync::<cardinal_identity::IdentityState>();
}

#[test]
fn display_names_are_unique() {
    // Two folders named `c` and one named `c (2)`: the second `c` cannot
    // show as `c (2)`, which is taken.
    let p = person(3, 0);
    let d0 = &p.devices[0];
    let (mut a, _) = Space::create(
        Profile::FILES,
        &p.log,
        &d0.space,
        &[p.enc.public_key()],
        Some(1),
    )
    .unwrap();
    for name in ["c", "c (2)", "c", "c.txt", "c.txt"] {
        a.write(
            &p.log,
            &d0.space,
            vec![files::create_folder(ROOT, name)],
            Some(2),
        )
        .unwrap();
    }
    let names: Vec<String> = Files::new(&a)
        .list(&ROOT)
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert_eq!(names, ["c", "c (2)", "c (2).txt", "c (3)", "c.txt"]);
}

#[test]
fn every_name_shown_is_one_a_disk_can_hold() {
    // One name with a slash in it, and the whole folder cannot be listed.
    let p = person(4, 0);
    let d0 = &p.devices[0];
    let (mut a, _) = Space::create(
        Profile::FILES,
        &p.log,
        &d0.space,
        &[p.enc.public_key()],
        None,
    )
    .unwrap();
    let long = format!("{}.txt", "\u{e9}".repeat(200));
    let mut write = |ops| a.write_entry(&p.log, &d0.space, ops, None).unwrap().0;
    for name in ["a-b", "a/b", "", "..", "nul\0", &long, &long] {
        write(vec![files::create_folder(ROOT, name)]);
    }
    let made = write(vec![files::create_file(
        ROOT,
        "f.md",
        &file(b"1"),
        0o644,
        None,
    )]);
    let f = files::created_node(&made, 0);
    let beside = |n: u8| SpaceOp::set_beside(f, files::FILE_CONTENT, Some(file(&[n]).to_value()));
    write(vec![beside(2), beside(3)]);

    let view = Files::with_device_names(&a, |_| "Kitchen/Laptop: \"A\"\\B\n".to_owned());
    let names: Vec<String> = view.list(&ROOT).into_iter().map(|e| e.name).collect();
    for n in &names {
        assert!(!n.contains(['/', '\0']) && n.len() <= 255, "{n:?}");
        assert!(!matches!(n.as_str(), "" | "." | ".."));
        assert!(view.resolve(n).is_some(), "{n:?} opens");
    }
    let e = "\u{e9}";
    let long = [
        format!("{} (2).txt", e.repeat(123)),
        format!("{}.txt", e.repeat(125)),
    ];
    let want = [
        "_",
        "_..",
        "a-b",
        "a-b (2)",
        "f (conflict, Kitchen-Laptop- -A--B- 2).md",
        "f (conflict, Kitchen-Laptop- -A--B-).md",
        "f.md",
        "nul-",
        &long[0],
        &long[1],
    ];
    assert_eq!(names, want);
}

#[test]
fn a_version_of_a_file_in_conflict_is_dropped_or_replaced_alone() {
    let p = person(5, 0);
    let d0 = &p.devices[0];
    let (mut a, _) = Space::create(
        Profile::FILES,
        &p.log,
        &d0.space,
        &[p.enc.public_key()],
        None,
    )
    .unwrap();
    let write = |a: &mut Space, ops| a.write_entry(&p.log, &d0.space, ops, None).unwrap().0;
    let made = write(
        &mut a,
        vec![files::create_file(ROOT, "f", &file(b"1"), 0o644, None)],
    );
    let f = files::created_node(&made, 0);
    let beside = |text: &[u8]| {
        let value = Some(file(text).to_value());
        SpaceOp::set_beside(f, files::FILE_CONTENT, value)
    };
    write(&mut a, vec![beside(b"2"), beside(b"3")]);
    write(&mut a, vec![beside(b"4")]);
    let held = |a: &Space| -> Vec<Content> {
        let versions = Files::new(a).content(&f).into_iter();
        versions.map(|v| v.content.unwrap()).collect()
    };
    let id = |a: &Space, k: usize| Files::new(a).content(&f)[k].id();
    assert_eq!(held(&a), [b"1", b"2", b"3", b"4"].map(|b| file(b)));

    // one of two that the same entry wrote
    let gone = id(&a, 1);
    let ops = Files::new(&a).without_versions(&f, |v| *v == gone, None);
    write(&mut a, ops);
    assert_eq!(held(&a), [b"1", b"3", b"4"].map(|b| file(b)));
    // the one shown, with another put in its place
    let (gone, last) = (id(&a, 2), id(&a, 0));
    let ops = Files::new(&a).without_versions(&f, |v| *v == gone, Some(last));
    write(&mut a, ops);
    assert_eq!(held(&a), [b"3", b"1"].map(|b| file(b)));
    // a save over the one shown
    let ops = Files::new(&a).replace_version(&f, Some(id(&a, 1)), &file(b"5"));
    write(&mut a, ops);
    assert_eq!(held(&a), [b"3", b"5"].map(|b| file(b)));
    // the last but one
    let gone = id(&a, 1);
    let ops = Files::new(&a).without_versions(&f, |v| *v == gone, None);
    write(&mut a, ops);
    assert_eq!(held(&a), [file(b"3")]);
    // a version it has no longer, and the only one it has
    let only = id(&a, 0);
    let files = Files::new(&a);
    assert!(files.without_versions(&f, |v| *v == gone, None).is_empty());
    assert!(files.without_versions(&f, |v| *v == only, None).is_empty());
}

#[test]
fn a_relationship_has_two_writers_no_owner_and_a_conversation() {
    let ana = person(11, 0);
    let bo = person(12, 0);
    let stranger = person(13, 0);
    let (mut a, genesis) = Space::create_with(
        Profile::RELATIONSHIP,
        &ana.log,
        &ana.devices[0].space,
        &[ana.enc.public_key(), bo.enc.public_key()],
        relationship::genesis_ops(ana.log.id(), bo.log.id()),
        None,
    )
    .unwrap();
    let c = relationship::conversation(&a).unwrap();
    // Both are writers, and nobody owns it: neither can add anyone, and
    // neither can end it alone.
    assert_eq!(a.owner(), None);
    assert_eq!(a.creator(), ana.log.id());
    for who in [&ana, &bo] {
        assert_eq!(
            a.role_of(&who.log.id()),
            Some(cardinal_space::entry::WRITER)
        );
    }
    assert_eq!(a.members().len(), 2);

    // Bo opens it with Bo's own key. A stranger's cannot.
    assert!(Space::open_genesis(&genesis, &[&stranger.enc], Some(ana.log.state())).is_err());
    let mut b = Space::open_genesis(&genesis, &[&bo.enc], Some(ana.log.state())).unwrap();
    assert_eq!(relationship::conversation(&b), Some(c));

    // Each writes, and each reads what the other wrote, in the same order.
    // What Bo writes is taken once his identity log is held, and not
    // before: it is not stored until then, and taken when it comes again
    // (D207).
    let hi = relationship::create_message(c, "hello");
    let sealed = a
        .write(&ana.log, &ana.devices[0].space, vec![hi], Some(1))
        .unwrap();
    b.receive(sealed, &[&bo.enc]).unwrap();
    let back = relationship::create_message(c, "hello yourself");
    let sealed = b
        .write(&bo.log, &bo.devices[0].space, vec![back], Some(2))
        .unwrap();
    assert_eq!(relationship::messages(&b).len(), 1);
    b.set_identity(bo.log.state());
    assert_eq!(relationship::messages(&b).len(), 2);
    assert!(matches!(
        a.receive(sealed.clone(), &[&ana.enc]),
        Err(cardinal_space::Error::KeyNotListed(_))
    ));
    assert_eq!(relationship::messages(&a).len(), 1);
    a.set_identity(bo.log.state());
    a.receive(sealed, &[&ana.enc]).unwrap();
    let said: Vec<(_, String)> = relationship::messages(&a)
        .into_iter()
        .map(|m| (m.author, m.text))
        .collect();
    assert_eq!(
        said,
        [
            (ana.log.id(), "hello".to_owned()),
            (bo.log.id(), "hello yourself".to_owned())
        ]
    );
    assert_eq!(relationship::messages(&a), relationship::messages(&b));

    // An identity that is not a member writes nothing that counts, even with
    // the key.
    let mut c2 = Space::open_genesis(&genesis, &[&bo.enc], Some(ana.log.state())).unwrap();
    for (_, s) in a.sealed_entries() {
        let _ = c2.receive(s.clone(), &[&bo.enc]);
    }
    c2.set_identity(bo.log.state());
    let all = [&ana.log, &bo.log, &stranger.log];
    let forged = relationship::create_message(c, "from a stranger");
    let (id, s) = c2
        .write_entry(
            &stranger.log,
            &stranger.devices[0].space,
            vec![forged],
            None,
        )
        .unwrap();
    // not stored until the stranger's log is held (D207)
    assert!(matches!(
        a.receive(s.clone(), &[&ana.enc]),
        Err(cardinal_space::Error::KeyNotListed(_))
    ));
    a.set_identity(stranger.log.state());
    a.receive(s, &[&ana.enc]).unwrap();
    // the stranger's signature is the stranger's, and nobody added them
    assert!(a.validity().author_ok.contains(&id) && !a.validity().is_valid(&id));
    assert_eq!(relationship::messages(&a).len(), 2);
    // nobody builds on what they hold to be invalid
    assert!(!a.heads().contains(&id) && a.dag().heads().contains(&id));
    let rules = cardinal_space::validity::by_rules(a.dag(), &all).unwrap();
    assert!(a.validity().valid == rules.valid && a.validity().members == rules.members);

    // Neither can add anyone, and neither can end it: a space with no
    // owner is never succeeded (D106), so a `succeed` in it is allowed to
    // no role, whoever writes it, and both may go on writing.
    let add = SpaceOp::add_member(stranger.log.id(), cardinal_space::entry::READER);
    let (added, _) = a
        .write_entry(&ana.log, &ana.devices[0].space, vec![add], None)
        .unwrap();
    assert!(!a.validity().is_valid(&added));
    let (named, _) = a
        .write_entry(
            &ana.log,
            &ana.devices[0].space,
            vec![SpaceOp::succeed_naming([5; 32], &[], [0; 32])],
            None,
        )
        .unwrap();
    assert!(!a.validity().is_valid(&named));
    b.set_identity(bo.log.state());
    for (_, s) in a.sealed_entries() {
        let _ = b.receive(s.clone(), &[&bo.enc]);
    }
    let (theirs, sealed) = b
        .write_entry(
            &bo.log,
            &bo.devices[0].space,
            vec![SpaceOp::succeed_naming([5; 32], &[], [0; 32])],
            None,
        )
        .unwrap();
    a.receive(sealed, &[&ana.enc]).unwrap();
    assert!(!a.validity().is_valid(&theirs) && !b.validity().is_valid(&theirs));
    assert_eq!(a.successor(), None);
    assert!(!a.ended() && !b.ended());
    let more = relationship::create_message(c, "anyone there?");
    let (id, _) = a
        .write_entry(&ana.log, &ana.devices[0].space, vec![more], None)
        .unwrap();
    assert!(a.validity().is_valid(&id));
    let rules = cardinal_space::validity::by_rules(a.dag(), &all).unwrap();
    assert!(a.validity().valid == rules.valid && rules.closed.is_empty());
}

#[test]
fn the_canonical_state_says_in_what_order_and_when_nodes_were_made() {
    // `state.md#canonical-state`: field 10 is a node's place in the order
    // the nodes were created in, counting from 0: log order, and within an
    // entry the order of its ops. Field 11 is the time of the entry that
    // created it.
    use cardinal_encoding::Value;
    let p = person(23, 0);
    let d0 = &p.devices[0];
    let (mut a, _) = Space::create(
        Profile::FILES,
        &p.log,
        &d0.space,
        &[p.enc.public_key()],
        None,
    )
    .unwrap();
    let folder = |name: &str| files::create_folder(ROOT, name);
    let (first, _) = a
        .write_entry(&p.log, &d0.space, vec![folder("b"), folder("a")], Some(100))
        .unwrap();
    let (second, _) = a
        .write_entry(&p.log, &d0.space, vec![folder("c")], None)
        .unwrap();
    // deleted, a node keeps its place
    let made = |e, i| cardinal_space::entry::derived_id(&e, i);
    a.write(
        &p.log,
        &d0.space,
        vec![SpaceOp::delete(made(first, 0))],
        Some(300),
    )
    .unwrap();
    let state = a.state().canonical();
    let records = state.get(1).and_then(Value::as_list).unwrap();
    let of = |id: [u8; 16]| {
        let all = records.iter().filter_map(Value::as_record);
        let mut found = all.filter(|r| r.get(1).and_then(Value::as_bytes) == Some(&id[..]));
        let r = found.next().unwrap();
        let rank = r.get(10).and_then(Value::as_uint);
        (rank, r.get(11).and_then(Value::as_uint))
    };
    assert_eq!(of(made(first, 0)), (Some(0), Some(100)));
    assert_eq!(of(made(first, 1)), (Some(1), Some(100)));
    // an entry that gives no time gives the node none
    assert_eq!(of(made(second, 0)), (Some(2), None));
    assert_eq!(records.len(), 3);
}

/// `state.md#deletion-yields-to-concurrent-work`: each deleted flag
/// remembers the delete that set it. A restore of a folder brings back what
/// deleting the folder took, and not a file deleted on its own before, as a
/// trash does; and a restore names what it restores, so a delete
/// concurrent with it yields.
#[test]
fn a_restore_brings_back_what_its_delete_took_and_nothing_else() {
    let p = person(23, 1);
    let (d0, d1) = (&p.devices[0], &p.devices[1]);
    let (mut a, genesis) = Space::create(
        Profile::FILES,
        &p.log,
        &d0.space,
        &[p.enc.public_key()],
        None,
    )
    .unwrap();
    let enc1 = p.log.open_encryption_key(d1).unwrap();
    let genesis = SealedEntry::decode(&genesis.encode()).unwrap();
    let mut b = Space::open_genesis(&genesis, &[&enc1], Some(p.log.state())).unwrap();
    let write = |s: &mut Space, d: &DeviceKeys, ops: Vec<SpaceOp>| {
        s.write_entry(&p.log, &d.space, ops, None).unwrap().0
    };
    let made = write(&mut a, d0, vec![files::create_folder(ROOT, "Trip")]);
    let trip = files::created_node(&made, 0);
    let made = write(
        &mut a,
        d0,
        ["a", "b", "c"]
            .iter()
            .map(|n| files::create_file(trip, n, &file(n.as_bytes()), 0o644, None))
            .collect(),
    );
    let [fa, fb, fc] = [0, 1, 2].map(|i| files::created_node(&made, i));
    let deleted = |s: &Space, n: &cardinal_space::NodeId| s.state().node(n).unwrap().deleted;
    // worked out from nothing, by the sharing and by the definition, the same
    let every_way = |s: &Space| {
        let valid = &s.validity().valid;
        let full = cardinal_space::State::compute(Profile::FILES, s.dag(), valid);
        assert_eq!(full.canonical(), s.state().canonical());
        let plain =
            cardinal_space::State::compute_by_definition(Profile::FILES, None, s.dag(), valid);
        assert_eq!(plain.canonical(), s.state().canonical());
    };

    write(&mut a, d0, vec![SpaceOp::delete(fc)]);
    write(&mut a, d0, vec![SpaceOp::delete(trip)]);
    assert!([trip, fa, fb, fc].iter().all(|n| deleted(&a, n)));
    write(&mut a, d0, vec![SpaceOp::restore(trip)]);
    assert!(!deleted(&a, &trip) && !deleted(&a, &fa) && !deleted(&a, &fb));
    assert!(
        deleted(&a, &fc),
        "deleted on its own before, it stays deleted"
    );
    let names: Vec<String> = Files::new(&a)
        .list_path("Trip")
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert_eq!(names, ["a", "b"]);
    every_way(&a);
    // the same arriving on another device, all at once
    sync(&a, &mut b, &enc1);
    assert_eq!(b.state().canonical(), a.state().canonical());
    every_way(&b);

    // one device restores c while the other deletes Trip: the restore
    // touches c and what is above it, so the delete takes only a and b
    write(&mut a, d0, vec![SpaceOp::restore(fc)]);
    write(&mut b, d1, vec![SpaceOp::delete(trip)]);
    sync(&a, &mut b, &enc1);
    sync(&b, &mut a, &p.enc);
    assert_eq!(b.state().canonical(), a.state().canonical());
    assert!(!deleted(&a, &fc), "restored");
    assert!(!deleted(&a, &trip), "touched by the restore");
    assert!(a.state().node(&trip).unwrap().delete_conflict);
    assert!(
        deleted(&a, &fa) && deleted(&a, &fb),
        "untouched, so deleted"
    );
    every_way(&a);
    every_way(&b);
    // a restore of Trip, left in delete conflict, brings back what the
    // delete that yielded there took beneath it
    write(&mut a, d0, vec![SpaceOp::restore(trip)]);
    assert!(!deleted(&a, &fa) && !deleted(&a, &fb) && !deleted(&a, &fc));
    assert!(!a.state().node(&trip).unwrap().delete_conflict);
    every_way(&a);
}

/// `state.md#deletion-yields-to-concurrent-work`: a delete of a node that
/// is already deleted does nothing. A file made in a deleted folder is not
/// flagged by a second delete of the folder, so it comes back when the
/// folder is restored. In the canonical state every node one delete took has that delete's
/// number, and a state that numbers its deletes otherwise is refused.
#[test]
fn a_delete_of_what_is_deleted_does_nothing() {
    let p = person(24, 1);
    let (d0, d1) = (&p.devices[0], &p.devices[1]);
    let (mut a, genesis) = Space::create(
        Profile::FILES,
        &p.log,
        &d0.space,
        &[p.enc.public_key()],
        None,
    )
    .unwrap();
    let enc1 = p.log.open_encryption_key(d1).unwrap();
    let genesis = SealedEntry::decode(&genesis.encode()).unwrap();
    let mut b = Space::open_genesis(&genesis, &[&enc1], Some(p.log.state())).unwrap();
    let write = |s: &mut Space, d: &DeviceKeys, ops: Vec<SpaceOp>| {
        s.write_entry(&p.log, &d.space, ops, None).unwrap().0
    };
    let deleted = |s: &Space, n: &cardinal_space::NodeId| s.state().node(n).unwrap().deleted;
    let every_way = |s: &Space| {
        let valid = &s.validity().valid;
        let full = cardinal_space::State::compute(Profile::FILES, s.dag(), valid);
        assert_eq!(full.canonical(), s.state().canonical());
        let plain =
            cardinal_space::State::compute_by_definition(Profile::FILES, None, s.dag(), valid);
        assert_eq!(plain.canonical(), s.state().canonical());
    };
    let made = write(&mut a, d0, vec![files::create_folder(ROOT, "Trip")]);
    let trip = files::created_node(&made, 0);
    let made = write(
        &mut a,
        d0,
        vec![files::create_file(trip, "a", &file(b"a"), 0o644, None)],
    );
    let fa = files::created_node(&made, 0);
    write(&mut a, d0, vec![SpaceOp::delete(trip)]);
    let made = write(
        &mut a,
        d0,
        vec![files::create_file(trip, "late", &file(b"l"), 0o644, None)],
    );
    let late = files::created_node(&made, 0);
    write(&mut a, d0, vec![SpaceOp::delete(trip)]);
    assert!(deleted(&a, &trip) && deleted(&a, &fa));
    assert!(!deleted(&a, &late), "the second delete does nothing");
    every_way(&a);
    write(&mut a, d0, vec![SpaceOp::restore(trip)]);
    assert!(!deleted(&a, &trip) && !deleted(&a, &fa) && !deleted(&a, &late));
    every_way(&a);

    // the other device deletes Trip again, and then deletes it once more
    // after a file is made in it
    sync(&a, &mut b, &enc1);
    write(&mut b, d1, vec![SpaceOp::delete(trip)]);
    sync(&b, &mut a, &p.enc);
    assert_eq!(a.state().canonical(), b.state().canonical());
    assert!([trip, fa, late].iter().all(|n| deleted(&a, n)));
    every_way(&a);
    // one delete took all three: they share its number
    let canonical = a.state().canonical();
    let numbers: Vec<u64> = canonical
        .list(1)
        .unwrap()
        .iter()
        .filter_map(|v| v.as_record())
        .map(|r| r.uint(6).unwrap())
        .collect();
    assert_eq!(numbers, [1; 3]);
    write(&mut b, d1, vec![SpaceOp::restore(trip)]);
    sync(&b, &mut a, &p.enc);
    assert!([trip, fa, late].iter().all(|n| !deleted(&a, n)));
    every_way(&a);

    // a canonical state whose deletes are not numbered from 1, in the
    // order its records first list them, is not one any device computes
    let renumbered = |canonical: &Record, by: &dyn Fn(u64) -> u64| -> Record {
        let list: Vec<cardinal_encoding::Value> = canonical
            .list(1)
            .unwrap()
            .iter()
            .map(|v| {
                let r = v.as_record().unwrap();
                match r.uint(6).unwrap() {
                    0 => r.clone().into(),
                    n => r.clone().with(6, by(n)).into(),
                }
            })
            .collect();
        canonical
            .clone()
            .with(1, cardinal_encoding::Value::List(list))
    };
    write(&mut a, d0, vec![SpaceOp::delete(late)]);
    write(&mut a, d0, vec![SpaceOp::delete(trip)]);
    let two = a.state().canonical();
    assert!(cardinal_space::State::from_canonical(Profile::FILES, &two).is_ok());
    let from_one = |n: u64| n + 1;
    let swapped = |n: u64| 3 - n;
    let ways: [&dyn Fn(u64) -> u64; 2] = [&from_one, &swapped];
    for by in ways {
        let bad = renumbered(&two, by);
        assert!(cardinal_space::State::from_canonical(Profile::FILES, &bad).is_err());
    }
}

#[test]
fn written_beside_supersedes_and_deletes_nothing() {
    // `state.md`: a `set` written beside adds its value and supersedes none;
    // a `delete` written beside deletes nothing and flags a delete conflict.
    let p = person(21, 0);
    let d0 = &p.devices[0];
    let (mut a, _) = Space::create(
        Profile::FILES,
        &p.log,
        &d0.space,
        &[p.enc.public_key()],
        None,
    )
    .unwrap();
    let write =
        |a: &mut Space, op: SpaceOp| a.write_entry(&p.log, &d0.space, vec![op], None).unwrap().0;
    let made = write(
        &mut a,
        files::create_file(ROOT, "f", &file(b"v1"), 0o644, None),
    );
    let f = files::created_node(&made, 0);
    let content = |text: &[u8]| Some(file(text).to_value());
    write(&mut a, SpaceOp::set(f, files::FILE_CONTENT, content(b"v2")));
    assert_eq!(
        a.state()
            .node(&f)
            .unwrap()
            .values(files::FILE_CONTENT)
            .len(),
        1
    );
    // it descends from v2, and still does not replace it
    let beside = write(
        &mut a,
        SpaceOp::set_beside(f, files::FILE_CONTENT, content(b"v3")),
    );
    let values = a
        .state()
        .node(&f)
        .unwrap()
        .values(files::FILE_CONTENT)
        .to_vec();
    assert_eq!(values.len(), 2);
    assert!(values.iter().any(|v| v.entry == beside));
    assert!(a.state().node(&f).unwrap().in_conflict(files::FILE_CONTENT));
    // and is superseded like any other
    write(&mut a, SpaceOp::set(f, files::FILE_CONTENT, content(b"v4")));
    assert_eq!(
        a.state()
            .node(&f)
            .unwrap()
            .values(files::FILE_CONTENT)
            .len(),
        1
    );

    write(&mut a, SpaceOp::delete_beside(f));
    let n = a.state().node(&f).unwrap();
    assert!(!n.deleted && n.delete_conflict);
    assert_eq!(a.state().conflicts().len(), 1);
    // worked out from nothing, the same
    let full = cardinal_space::State::compute(Profile::FILES, a.dag(), &a.validity().valid);
    assert_eq!(full.canonical(), a.state().canonical());
    let plain = cardinal_space::State::compute_by_definition(
        Profile::FILES,
        None,
        a.dag(),
        &a.validity().valid,
    );
    assert_eq!(plain.canonical(), a.state().canonical());
    // a plain delete still deletes
    write(&mut a, SpaceOp::delete(f));
    assert!(a.state().node(&f).unwrap().deleted);
}

#[test]
fn no_space_is_public() {
    // D102: no entry carries its epoch key in the clear, and one that does
    // is rejected by any holder.
    let p = person(22, 0);
    let d0 = &p.devices[0];
    let (mut a, genesis) = Space::create(
        Profile::FILES,
        &p.log,
        &d0.space,
        &[p.enc.public_key()],
        None,
    )
    .unwrap();
    assert!(!Record::decode(&genesis.encode()).unwrap().contains(5));
    let (set, sealed_set) = a
        .write_entry(
            &p.log,
            &d0.space,
            vec![files::create_folder(ROOT, "x")],
            None,
        )
        .unwrap();
    assert!(a.validity().is_valid(&set));
    assert!(!Record::decode(&sealed_set.encode()).unwrap().contains(5));
    let mut with_key = Record::decode(&sealed_set.encode()).unwrap();
    let epoch = a.keyring().get(&sealed_set.epoch()).unwrap().clone();
    with_key.insert(5, *epoch.bytes());
    assert!(SealedEntry::decode(&with_key.encode()).is_err());
    let mut b = Space::open_genesis(&genesis, &[&p.enc], Some(p.log.state())).unwrap();
    b.receive(sealed_set, &[&p.enc]).unwrap();
    assert!(b.validity().is_valid(&set));
}

/// D111 (`spaces.md#distribution`): every member reads a space's whole
/// history. A `start` with field 2, the retired policy, as 0.1.29 wrote for
/// a group that was not to share its history, means what it would without
/// it. An addition starts no epoch, every `rotate` carries the keys it
/// supersedes, and someone added after a rotation walks back to the
/// genesis. `set_policy` (op 6) is allowed to no role, the owner's
/// included.
#[test]
fn history_is_always_shared() {
    use cardinal_space::{EpochKey, SpaceEntryBuilder};
    let ana = person(31, 0);
    let ben = person(32, 0);
    let cy = person(33, 0);
    let dev = &ana.devices[0];
    // a group 0.1.29 made with history false
    let start = Record::new()
        .with(0, 1u32)
        .with(1, 4u32)
        .with(2, Record::new().with(1, false))
        .with(5, cardinal_space::entry::draft_protocol());
    let epoch0 = EpochKey::generate();
    let wraps = vec![epoch0.wrap(ana.enc.public_key())];
    let g = SpaceEntryBuilder::genesis(
        ana.log.id(),
        cardinal_space::space::author_head(&ana.log, &dev.key()),
        epoch0.id(),
    )
    .op(SpaceOp::from_record(start))
    .op(SpaceOp::add_member(
        ana.log.id(),
        cardinal_space::group::OWNER,
    ))
    .wraps(&wraps)
    .sign(&dev.space)
    .unwrap();
    let genesis = SealedEntry::seal(&g, &epoch0, Some(wraps)).unwrap();
    let mut a = Space::open_genesis(&genesis, &[&ana.enc], Some(ana.log.state())).unwrap();
    assert!(a.validity().is_valid(&a.id()));
    a.write(
        &ana.log,
        &dev.space,
        vec![files::create_folder(ROOT, "before")],
        None,
    )
    .unwrap();
    // adding Ben wraps the current key for him, and starts no epoch
    let writer = cardinal_space::group::WRITER;
    let added = a
        .add_members(
            &ana.log,
            &dev.space,
            &[(ben.log.id(), writer, ben.enc.public_key())],
            vec![],
            None,
        )
        .unwrap();
    assert_eq!(added.epoch(), epoch0.id());
    assert_eq!(a.current_epoch(), Some(epoch0.id()));
    let held: Vec<SealedEntry> = a
        .dag()
        .log_order()
        .iter()
        .map(|x| a.sealed(x).unwrap().clone())
        .collect();
    let ring = Space::keys_in(&held, &[&ben.enc]);
    assert!(Space::open_genesis_with(&genesis, ring, None).is_ok());
    // a rotation carries the key it supersedes, so Cy, added after it,
    // opens the genesis too
    let (_, k1) = a
        .rotate(
            &ana.log,
            &dev.space,
            &[ana.enc.public_key(), ben.enc.public_key()],
            vec![],
            None,
        )
        .unwrap();
    a.add_members(
        &ana.log,
        &dev.space,
        &[(cy.log.id(), writer, cy.enc.public_key())],
        vec![],
        None,
    )
    .unwrap();
    assert_eq!(a.current_epoch(), Some(k1.id()));
    let held: Vec<SealedEntry> = a
        .dag()
        .log_order()
        .iter()
        .map(|x| a.sealed(x).unwrap().clone())
        .collect();
    let ring = Space::keys_in(&held, &[&cy.enc]);
    assert!(ring.get(&epoch0.id()).is_some());
    let mut c = Space::open_genesis_with(&genesis, ring.clone(), None).unwrap();
    c.set_identities([ana.log.state(), ben.log.state(), cy.log.state()]);
    for s in &held[1..] {
        c.receive(s.clone(), &[&cy.enc]).unwrap();
    }
    assert_eq!(c.validity().valid, a.validity().valid);
    assert_eq!(c.state().canonical(), a.state().canonical());
    // the owner's `set_policy`, as it was written, is allowed to no role
    let old = SpaceOp::from_record(
        Record::new()
            .with(0, 6u32)
            .with(1, Record::new().with(1, true)),
    );
    let (set, _) = a
        .write_entry(&ana.log, &dev.space, vec![old], None)
        .unwrap();
    assert!(!a.validity().is_valid(&set));
}

/// D112 (`spaces.md#control-operations`, `evolution.md#a-base-a-device-does-not-know`):
/// a space speaks the base its genesis names. One naming a base this
/// software does not know is not accepted: it does not open, by its wraps
/// or by keys learned elsewhere. No genesis is implicit
/// (`evolution.md#declaring-what-you-speak`): one that names no base is
/// malformed, and no entry is made or read of it.
#[test]
fn a_space_of_a_base_this_software_does_not_know() {
    use cardinal_space::{EpochKey, Keyring, SpaceEntryBuilder};
    let p = person(41, 0);
    let dev = &p.devices[0];
    let one = cardinal_identity::suites::space_suite_1();
    let genesis = |protocol: Option<Record>| {
        let mut start = Record::new().with(0, 1u32).with(1, 4u32);
        if let Some(p) = protocol {
            start.insert(5, p);
        }
        let epoch = EpochKey::generate();
        let wraps = vec![epoch.wrap(p.enc.public_key())];
        let g = SpaceEntryBuilder::genesis(
            p.log.id(),
            cardinal_space::space::author_head(&p.log, &dev.key()),
            epoch.id(),
        )
        .op(SpaceOp::from_record(start))
        .op(SpaceOp::add_member(
            p.log.id(),
            cardinal_space::group::OWNER,
        ))
        .wraps(&wraps)
        .sign(&dev.space);
        g.map(|g| (SealedEntry::seal(&g, &epoch, Some(wraps)).unwrap(), epoch))
    };
    let named = |base: [u8; 32], suite: Option<[u8; 32]>| {
        Some(Record::new().with(1, base).with_opt(3, suite))
    };
    let (g, _) = genesis(named([0; 32], Some(one))).unwrap();
    let sp = Space::open_genesis(&g, &[&p.enc], Some(p.log.state())).unwrap();
    assert!(sp.validity().is_valid(&sp.id()));
    assert!(matches!(
        genesis(None),
        Err(cardinal_space::Error::Malformed(
            "a genesis names its protocol"
        ))
    ));
    // a genesis of this base names its suite (D136): one that does not is
    // malformed, and one naming a suite this software does not read is
    // held, not accepted
    assert!(matches!(
        genesis(named([0; 32], None)),
        Err(cardinal_space::Error::Malformed(
            "a genesis names its suite"
        ))
    ));
    let (g, _) = genesis(named([0; 32], Some([7; 32]))).unwrap();
    let refused = Space::open_genesis(&g, &[&p.enc], Some(p.log.state()));
    assert!(matches!(refused, Err(cardinal_space::Error::UnknownSuite(s)) if s == [7; 32]));
    let (g, epoch) = genesis(named([9; 32], None)).unwrap();
    let refused = Space::open_genesis(&g, &[&p.enc], Some(p.log.state()));
    assert!(matches!(refused, Err(cardinal_space::Error::UnknownBase(b)) if b == [9; 32]));
    let mut ring = Keyring::new();
    ring.add(epoch);
    let refused = Space::open_genesis_with(&g, ring, None);
    assert!(matches!(
        refused,
        Err(cardinal_space::Error::UnknownBase(_))
    ));
}

/// D121 (`profiles.md#not-in-base-1`): account kinds 8, `storage label`,
/// and 9, `token`, are not in base 1 (12 is, since D164). Nothing here
/// writes them; one another device wrote is a node of a kind this software
/// does not know: kept in the state, and read as nothing by every reading
/// of the account.
#[test]
fn account_kinds_outside_base_1_are_kept_and_read_as_nothing() {
    let p = person(43, 0);
    let dev = &p.devices[0];
    let (mut a, _) = Space::create(
        Profile::ACCOUNT,
        &p.log,
        &dev.space,
        &[p.enc.public_key()],
        None,
    )
    .unwrap();
    let id = [7u8; 32];
    let ops = vec![
        SpaceOp::create(
            NodeKind::Uint(8),
            ROOT,
            "storage label",
            Record::new().with(1, [1u8; 32]).with(2, id).with(3, 0u64),
        ),
        SpaceOp::create(
            NodeKind::Uint(9),
            ROOT,
            "token",
            Record::new().with(1, [2u8; 16]).with(2, id),
        ),
    ];
    let before = a.state().canonical();
    a.write(&p.log, &dev.space, ops, None).unwrap();
    let kept: Vec<u64> = a
        .state()
        .children(&ROOT)
        .iter()
        .filter_map(|n| match n.kind {
            NodeKind::Uint(k) => Some(k),
            NodeKind::Named(_) => None,
        })
        .collect();
    for k in [8, 9] {
        assert!(kept.contains(&k), "kind {k} is kept: {kept:?}");
    }
    assert_ne!(a.state().canonical(), before);
    let st = a.state();
    assert!(account::contacts(st).is_empty());
    assert!(account::spaces(st).is_empty());
    assert!(account::hosts(st).is_empty());
    assert!(account::invitations(st).is_empty());
    assert!(account::personas(st).is_empty());
    assert!(account::devices(st).is_empty());
    // and nothing this software defines is numbered 8 or 9
    for k in [
        account::CONTACT,
        account::SPACE,
        account::HOST,
        account::DEVICE,
        account::SECRET,
        account::SETTING,
        account::PLACEMENT,
        account::INVITATION,
        account::INVITATION_USE,
        account::SELF,
        account::NOT_THIS_HOST,
        account::NETWORK,
        account::PERSONA,
        account::GUARDIANS,
        account::JOURNAL,
    ] {
        assert!(![8, 9].contains(&k), "kind {k}");
    }
}

/// D116 (`evolution.md#the-base-is-frozen`): software made to a draft
/// names the zero base in the protocol record of every genesis it writes,
/// a space's as well as an identity's, and never leaves the record out.
/// A space's names space suite 1 too, in field 3, by its draft name
/// (D136); an identity's names no suite.
#[test]
fn every_genesis_written_here_names_the_zero_base() {
    use cardinal_space::entry::{draft_protocol, Succession};
    use cardinal_space::{EpochKey, SpaceOpBody, State};
    let p = person(42, 0);
    let dev = &p.devices[0];
    let named = |sp: &Space| {
        let g = sp.entry(&sp.id()).expect("its genesis");
        let start = g.ops().iter().find_map(|o| match o.body() {
            SpaceOpBody::Start { protocol, .. } => Some(protocol.clone()),
            _ => None,
        });
        start.expect("a start")
    };
    let zero = Record::new().with(1, [0u8; 32]).with(
        3,
        *blake3::hash(b"cardinal draft space suite: 1").as_bytes(),
    );
    assert_eq!(draft_protocol(), zero);
    let (made, _) = Space::create(
        Profile::FILES,
        &p.log,
        &dev.space,
        &[p.enc.public_key()],
        None,
    )
    .unwrap();
    assert_eq!(named(&made), zero);
    // a successor's start has fields 3, 4, 6 and 8 all, or none (D168)
    let from = Succession {
        succeeds: Some(made.id()),
        initial_state: Some(Record::new().with(1, vec![9u8; 32])),
        cut: made.heads(),
        ..Succession::default()
    };
    let (next, _) = Space::create_successor(
        Profile::FILES,
        &from,
        EpochKey::generate(),
        State::new(Profile::FILES),
        &p.log,
        &dev.space,
        &[p.enc.public_key()],
        vec![SpaceOp::add_member(
            p.log.id(),
            cardinal_space::group::OWNER,
        )],
        None,
    )
    .unwrap();
    assert_eq!(named(&next), zero);
    // and the identity's own genesis, field 5
    let g = p.log.get(&p.log.id()).expect("the genesis");
    assert_eq!(g.protocol(), Some(&cardinal_identity::Protocol::draft()));
    assert_eq!(
        cardinal_identity::Protocol::draft().to_record(),
        Record::new().with(1, [0u8; 32])
    );
}

/// D70 (`profiles.md#reach`). Two of a person's devices are both hosts,
/// and each sets the reach list again at the same moment, with a new token
/// for itself and the token it had read for the other. The node then
/// holds two lists that name each host, with two tokens each. Read, each
/// host is there once, where it first stands; every token either was
/// given is still known as given; and nothing in the reading depends on
/// which device is which host, so no device has a result to set that
/// another would set differently. It once grew without end: each device
/// took the other's stale token for its own to renew, and then each set
/// "the one result" by its own view of the account.
/// The tokens a person ever gave in a space are known from the entries
/// present, however they arrived: one held for its parent counts once the
/// parent comes, and not before. (They are kept as entries arrive, since a
/// host asks at every batch, and going through the history each time was
/// quadratic over a large first sync.)
#[test]
fn every_token_given_is_known_however_the_entries_arrive() {
    use cardinal_space::relationship::{reach_ever, Reach};
    let p = person(9, 0);
    let other = person(10, 0);
    let me = p.log.id();
    let (mut a, genesis) = Space::create_with(
        Profile::RELATIONSHIP,
        &p.log,
        &p.devices[0].space,
        &[p.enc.public_key(), other.enc.public_key()],
        relationship::genesis_ops(me, other.log.id()),
        None,
    )
    .unwrap();
    let one = |token: u8| Reach {
        endpoints: Vec::new(),
        host: [0xa0; 32],
        token: [token; 16],
        extra: Default::default(),
    };
    let first = a
        .write(
            &p.log,
            &p.devices[0].space,
            vec![relationship::set_reach(&me, &[one(1)])],
            None,
        )
        .unwrap();
    let second = a
        .write(
            &p.log,
            &p.devices[0].space,
            vec![relationship::set_reach(&me, &[one(2)])],
            None,
        )
        .unwrap();
    let tokens = |s: &Space| {
        let mut t: Vec<u8> = reach_ever(s, &me).iter().map(|r| r.token[0]).collect();
        t.sort();
        t
    };
    assert_eq!(tokens(&a), [1, 2]);

    let mut b = Space::open_genesis(&genesis, &[&p.enc], Some(p.log.state())).unwrap();
    b.receive(second, &[&p.enc]).unwrap();
    assert_eq!(
        tokens(&b),
        Vec::<u8>::new(),
        "held for its parent, it is not here yet"
    );
    b.receive(first.clone(), &[&p.enc]).unwrap();
    assert_eq!(tokens(&b), [1, 2]);
    // The same entry again changes nothing.
    b.receive(first, &[&p.enc]).unwrap();
    assert_eq!(tokens(&b), [1, 2]);
}

#[test]
fn two_hosts_setting_the_reach_list_at_once_are_each_one_host() {
    use cardinal_space::relationship::{reach_ever, reach_of, Reach};
    let p = person(7, 1);
    let (d0, d1) = (&p.devices[0], &p.devices[1]);
    let other = person(8, 0);
    let me = p.log.id();
    let (mut space, _) = Space::create_with(
        Profile::RELATIONSHIP,
        &p.log,
        &d0.space,
        &[p.enc.public_key(), other.enc.public_key()],
        relationship::genesis_ops(me, other.log.id()),
        None,
    )
    .unwrap();
    let (host0, host1) = ([0xa0u8; 32], [0xa1u8; 32]);
    let one = |host: [u8; 32], token: u8| Reach {
        endpoints: Vec::new(),
        host,
        token: [token; 16],
        extra: Default::default(),
    };
    // What both had read: each host with an old token.
    let old = relationship::set_reach(&me, &[one(host0, 1), one(host1, 2)]);
    space.write(&p.log, &d0.space, vec![old], None).unwrap();
    // Each renews its own at the same moment.
    let by0 = relationship::set_reach(&me, &[one(host0, 11), one(host1, 2)]);
    let (first, _) = space
        .write_entry(&p.log, &d0.space, vec![by0], None)
        .unwrap();
    let by1 = relationship::set_reach(&me, &[one(host0, 1), one(host1, 12)]);
    let (second, _) = space
        .write_concurrent(&p.log, &d1.space, &[first], vec![by1], None)
        .unwrap();
    assert_eq!(space.state().reach_values(&me, 1).len(), 2);
    // Each host once, as the list later in log order has it.
    let dag = space.dag();
    let read = match dag.position(&first) > dag.position(&second) {
        true => [one(host0, 11), one(host1, 2)],
        false => [one(host0, 1), one(host1, 12)],
    };
    assert_eq!(reach_of(&space, &me), read);
    // Every token given is known, read now or not: each serves until it
    // is revoked.
    let ever: Vec<u8> = reach_ever(&space, &me).iter().map(|r| r.token[0]).collect();
    for token in [1, 2, 11, 12] {
        assert!(ever.contains(&token), "{token} is forgotten");
    }

    // A list that names a host twice, as an earlier version left them,
    // names it once, where it first stands.
    let twice = [one(host0, 11), one(host1, 12), one(host0, 3), one(host0, 4)];
    let set = relationship::set_reach(&me, &twice);
    space.write(&p.log, &d0.space, vec![set], None).unwrap();
    assert_eq!(reach_of(&space, &me), [one(host0, 11), one(host1, 12)]);
    // An empty list beside one that names a host reads as empty.
    let no = relationship::set_reach(&me, &[]);
    let (no, _) = space
        .write_entry(&p.log, &d0.space, vec![no], None)
        .unwrap();
    let yes = relationship::set_reach(&me, &[one(host1, 12)]);
    space
        .write_concurrent(&p.log, &d1.space, &[no], vec![yes], None)
        .unwrap();
    assert!(reach_of(&space, &me).is_empty());
}

/// D71 (`profiles.md#account`, kind 13). Where two self nodes were made at
/// once, every device reads the one with the lowest node id, whichever
/// came first. A contact's petname absent or empty is none: the name they
/// suggest is shown, marked as theirs.
#[test]
fn a_name_that_travels_of_more_than_256_bytes_violates_the_profile() {
    use cardinal_space::account::{Regard, DEVICE_NAME, SUGGESTED};
    // D181, D198, D203 #1: the name in a self node, the one a contact
    // suggests, a device's name: names that travel. One of more than 256
    // bytes is malformed, never cut short; the op that holds it violates
    // the profile, so its entry is not accepted for state, as a whole.
    let p = person(6, 1);
    let d0 = &p.devices[0];
    let (mut acct, _) = Space::create(
        Profile::ACCOUNT,
        &p.log,
        &d0.space,
        &[p.enc.public_key()],
        None,
    )
    .unwrap();
    let long = "a".repeat(257);
    let fits = "a".repeat(256);
    let (e, _) = acct
        .write_entry(
            &p.log,
            &d0.space,
            vec![account::create_self(&long), account::create_self("Ana")],
            None,
        )
        .unwrap();
    assert!(!acct.state().is_accepted(&e), "the whole entry");
    assert_eq!(account::self_node(acct.state()), None);
    acct.write_entry(&p.log, &d0.space, vec![account::create_self(&fits)], None)
        .unwrap();
    assert_eq!(
        account::self_node(acct.state()).map(|(_, n)| n),
        Some(fits.clone())
    );
    let op = account::create_contact_suggesting(
        &[3; 32],
        "Cousin",
        Some(&long),
        &[7; 32],
        Regard::default(),
        None,
    );
    let (e, _) = acct.write_entry(&p.log, &d0.space, vec![op], None).unwrap();
    assert!(!acct.state().is_accepted(&e));
    assert!(account::contacts(acct.state()).is_empty());
    let op = account::create_contact_suggesting(
        &[3; 32],
        "Cousin",
        Some("Ana"),
        &[7; 32],
        Regard::default(),
        None,
    );
    acct.write_entry(&p.log, &d0.space, vec![op], None).unwrap();
    let c = account::contacts(acct.state());
    assert_eq!(c[0].suggested.as_deref(), Some("Ana"));
    // a `set` of the field, too
    let set = SpaceOp::set(c[0].node, SUGGESTED, Some(Value::from(long.as_str())));
    let (e, _) = acct
        .write_entry(&p.log, &d0.space, vec![set], None)
        .unwrap();
    assert!(!acct.state().is_accepted(&e));
    assert_eq!(
        account::contacts(acct.state())[0].suggested.as_deref(),
        Some("Ana")
    );
    // and a device's name
    let (e, _) = acct
        .write_entry(
            &p.log,
            &d0.space,
            vec![account::create_device(&[5; 32], &long, false, false)],
            None,
        )
        .unwrap();
    assert!(!acct.state().is_accepted(&e));
    let (dev, _) = acct
        .write_entry(
            &p.log,
            &d0.space,
            vec![account::create_device(&[5; 32], "phone", false, false)],
            None,
        )
        .unwrap();
    let node = files::created_node(&dev, 0);
    let set = SpaceOp::set(node, DEVICE_NAME, Some(Value::from(long.as_str())));
    let (e, _) = acct
        .write_entry(&p.log, &d0.space, vec![set], None)
        .unwrap();
    assert!(!acct.state().is_accepted(&e));
}

#[test]
fn the_lowest_self_node_counts_and_a_petname_may_be_none() {
    use cardinal_space::account::{Regard, PETNAME};
    let p = person(6, 1);
    let d0 = &p.devices[0];
    let (mut acct, _) = Space::create(
        Profile::ACCOUNT,
        &p.log,
        &d0.space,
        &[p.enc.public_key()],
        None,
    )
    .unwrap();
    assert_eq!(account::self_node(acct.state()), None);
    let (first, _) = acct
        .write_entry(&p.log, &d0.space, vec![account::create_self("Ana")], None)
        .unwrap();
    let (second, _) = acct
        .write_entry(&p.log, &d0.space, vec![account::create_self("Ana L")], None)
        .unwrap();
    let (a, b) = (
        files::created_node(&first, 0),
        files::created_node(&second, 0),
    );
    let lowest = if a < b { (a, "Ana") } else { (b, "Ana L") };
    assert_eq!(
        account::self_node(acct.state()),
        Some((lowest.0, lowest.1.to_owned()))
    );

    let (cy, bo) = ([3u8; 32], [4u8; 32]);
    let ops = vec![
        account::create_contact_suggesting(
            &cy,
            "Cousin",
            Some("Cy"),
            &[7; 32],
            Regard::default(),
            None,
        ),
        // as a release before kept it: no suggested name
        account::create_contact(&bo, "Bo", &[8; 32], Regard::default()),
    ];
    let (made, _) = acct.write_entry(&p.log, &d0.space, ops, None).unwrap();
    let shown = |st: &cardinal_space::State| {
        let mut v: Vec<(String, bool, Option<String>)> = account::contacts(st)
            .into_iter()
            .map(|c| (c.petname, c.own, c.suggested))
            .collect();
        v.sort();
        v
    };
    assert_eq!(
        shown(acct.state()),
        [
            ("Bo".to_owned(), true, None),
            ("Cousin".to_owned(), true, Some("Cy".to_owned()))
        ]
    );
    let clear = account::set_field(files::created_node(&made, 0), PETNAME, "");
    let absent = SpaceOp::set(files::created_node(&made, 1), PETNAME, None);
    acct.write(&p.log, &d0.space, vec![clear, absent], None)
        .unwrap();
    // Bo suggested nothing that was kept: the start of their id.
    assert_eq!(
        shown(acct.state()),
        [
            ("04040404".to_owned(), false, None),
            ("Cy".to_owned(), false, Some("Cy".to_owned()))
        ]
    );
}

/// D75 under a succession (`profiles.md#account`, "A successor takes its
/// place"). What the account records of a no for a space holds for the
/// space that succeeded it, by field 4; a device that follows where
/// another of the person's wrote the successor's node first sets on it
/// what it lacks of the no; and a yes clears the no along the chain.
#[test]
fn a_no_for_a_space_holds_for_its_successor() {
    let p = person(6, 0);
    let d0 = &p.devices[0];
    let (mut acct, _) = Space::create(
        Profile::ACCOUNT,
        &p.log,
        &d0.space,
        &[p.enc.public_key()],
        None,
    )
    .unwrap();
    let (old, new, host) = ([1u8; 32], [2u8; 32], [3u8; 32]);
    let write = |acct: &mut Space, ops: Vec<SpaceOp>| {
        if !ops.is_empty() {
            acct.write(&p.log, &d0.space, ops, None).unwrap();
        }
    };
    // the successor's node, as a device that followed first wrote it
    let there = account::successor_ops(acct.state(), &old, &new, "Club");
    write(&mut acct, there);
    // and the no, said for the old space afterwards on another device
    let no = account::say_no_ops(acct.state(), &old, "Club");
    write(&mut acct, no);
    let out = account::not_this_host_ops(acct.state(), &[old], "Club", &host);
    write(&mut acct, out);
    assert_eq!(account::succeeded_chain(acct.state(), &new), [new, old]);
    let both = account::hosts_no(acct.state(), &new);
    assert!(both.no_hosts && both.not_this(&host));
    assert_eq!((both.nodes.len(), both.before.len()), (1, 1));
    // The device that follows now writes the no on the successor's node.
    let missing = account::successor_ops(acct.state(), &old, &new, "Club");
    assert_eq!(missing.len(), 2, "{missing:?}");
    write(&mut acct, missing);
    let own = account::hosts_no_in(acct.state(), &[new]);
    assert!(own.no_hosts && own.not_this(&host));
    assert!(account::successor_ops(acct.state(), &old, &new, "Club").is_empty());
    // Taking out a host recorded before is nothing more.
    assert!(account::not_this_host_ops(acct.state(), &[new, old], "Club", &host).is_empty());
    // A yes in the successor clears the no for it and before it.
    let yes = account::yes_ops(acct.state(), &[new, old], &[host]);
    write(&mut acct, yes);
    let after = account::hosts_no(acct.state(), &new);
    assert!(!after.no_hosts && !after.not_this(&host));
}

/// Two contact nodes for one identity, made at once on two devices, are
/// one contact: trusted only where every node says so and none refuses.
#[test]
fn two_nodes_for_one_contact_are_judged_together() {
    use account::{Regard, REFUSED, TRUSTED};
    let p = person(7, 0);
    let d0 = &p.devices[0];
    let (mut acct, _) = Space::create(
        Profile::ACCOUNT,
        &p.log,
        &d0.space,
        &[p.enc.public_key()],
        None,
    )
    .unwrap();
    let cy = [3u8; 32];
    let ops = vec![
        account::create_contact(&cy, "Cy", &[7; 32], Regard::default()),
        account::create_contact(&cy, "Cy", &[8; 32], Regard::default()),
    ];
    acct.write(&p.log, &d0.space, ops, None).unwrap();
    let all = account::contacts(acct.state());
    assert_eq!(account::nodes_of(&all, &cy).len(), 2);
    assert!(account::connects(&all, &cy));
    assert!(
        !account::connects(&all, &[4; 32]),
        "nobody's node is no contact"
    );
    let one = all[1].node;
    let hosts_only = account::set_field(one, TRUSTED, false);
    acct.write(&p.log, &d0.space, vec![hosts_only], None)
        .unwrap();
    let all = account::contacts(acct.state());
    assert!(!account::connects(&all, &cy) && !account::refused(&all, &cy));
    let refuse = account::set_field(one, REFUSED, true);
    acct.write(&p.log, &d0.space, vec![refuse], None).unwrap();
    assert!(account::refused(&account::contacts(acct.state()), &cy));
}

/// Two records of one contact (`profiles.md#account`, designer
/// 2026-11-22): the next change merges them into the lowest, with the
/// cautious values, the petname written last, and the rest deleted, in one
/// entry. When another device, at the same time, changes the record being
/// deleted, the delete yields and that record stays; every record still
/// counts, so its refusal holds, and the next change merges again.
#[test]
fn two_records_of_one_contact_merge_and_a_race_stays_safe() {
    use account::{Regard, PETNAME, REFUSED, TRUSTED};
    let p = person(9, 1);
    let (d0, d1) = (&p.devices[0], &p.devices[1]);
    let (mut a, genesis) = Space::create(
        Profile::ACCOUNT,
        &p.log,
        &d0.space,
        &[p.enc.public_key()],
        None,
    )
    .unwrap();
    let enc1 = p.log.open_encryption_key(d1).unwrap();
    let genesis = SealedEntry::decode(&genesis.encode()).unwrap();
    let mut b = Space::open_genesis(&genesis, &[&enc1], Some(p.log.state())).unwrap();
    let write = |s: &mut Space, d: &DeviceKeys, ops: Vec<SpaceOp>, t: u64| {
        s.write_entry(&p.log, &d.space, ops, Some(t)).unwrap().0
    };
    let cy = [3u8; 32];
    let rel = [7u8; 32];
    let hosts_only = Regard {
        trusted: false,
        introductions: true,
    };
    // made at once on two devices, one naming them "Cy", one "Cyril"
    write(
        &mut a,
        d0,
        vec![account::create_contact(&cy, "Cy", &rel, Regard::default())],
        10,
    );
    write(
        &mut b,
        d1,
        vec![account::create_contact(&cy, "Cyril", &rel, hosts_only)],
        20,
    );
    sync(&a, &mut b, &enc1);
    sync(&b, &mut a, &p.enc);
    let all = account::contacts(a.state());
    assert_eq!(account::nodes_of(&all, &cy).len(), 2);
    assert!(!account::connects(&all, &cy), "trusted only if all are");
    // the next change, made where all is seen: one record, merged
    let ops = account::contact_change(&a, &cy, &[(account::CATEGORY, Some("Family".into()))]);
    write(&mut a, d0, ops, 30);
    let all = account::contacts(a.state());
    let left = account::nodes_of(&all, &cy);
    assert_eq!(left.len(), 1, "{left:?}");
    let low = left[0];
    assert!(!low.regard.trusted, "the cautious value");
    assert_eq!(low.petname, "Cyril", "the petname written last");
    assert_eq!(low.category, "Family");
    assert!(
        account::contact_change(&a, &cy, &[]).is_empty(),
        "nothing more to merge"
    );

    // Again from two records, with a race: one device merges while the
    // other, not having seen it, refuses on every record
    let mut a2 = {
        let (s, g) = Space::create(
            Profile::ACCOUNT,
            &p.log,
            &d0.space,
            &[p.enc.public_key()],
            None,
        )
        .unwrap();
        let g = SealedEntry::decode(&g.encode()).unwrap();
        (
            s,
            Space::open_genesis(&g, &[&enc1], Some(p.log.state())).unwrap(),
        )
    };
    let (x, y) = (&mut a2.0, &mut a2.1);
    write(
        x,
        d0,
        vec![account::create_contact(&cy, "Cy", &rel, Regard::default())],
        10,
    );
    write(
        y,
        d1,
        vec![account::create_contact(&cy, "Cy", &rel, Regard::default())],
        11,
    );
    sync(x, y, &enc1);
    sync(y, x, &p.enc);
    let merge = account::contact_change(x, &cy, &[(PETNAME, Some("C".into()))]);
    assert!(merge
        .iter()
        .any(|o| matches!(o.body(), cardinal_space::SpaceOpBody::Delete { .. })));
    write(x, d0, merge, 30);
    let nodes: Vec<_> = account::contacts(y.state())
        .iter()
        .map(|c| c.node)
        .collect();
    let refuse: Vec<SpaceOp> = nodes
        .iter()
        .map(|n| account::set_field(*n, REFUSED, true))
        .collect();
    write(y, d1, refuse, 31);
    sync(x, y, &enc1);
    sync(y, x, &p.enc);
    assert_eq!(x.state().canonical(), y.state().canonical());
    let all = account::contacts(x.state());
    assert_eq!(account::nodes_of(&all, &cy).len(), 2, "the delete yielded");
    assert!(account::refused(&all, &cy), "and the refusal holds");
    assert!(!account::connects(&all, &cy));
    // the next change merges again, refused
    let again = account::contact_change(x, &cy, &[(TRUSTED, Some(true.into()))]);
    write(x, d0, again, 40);
    let all = account::contacts(x.state());
    let one = account::nodes_of(&all, &cy);
    assert_eq!(one.len(), 1);
    assert!(one[0].refused && account::refused(&all, &cy));
}

/// D163 (`profiles.md#account`, "Two records of one contact"): records
/// that name different relationship spaces are never merged, since that
/// would drop a relationship. The next change is set on each, and none is
/// deleted.
#[test]
fn two_records_naming_different_relationships_are_not_merged() {
    use account::{Regard, PETNAME};
    let p = person(11, 0);
    let d0 = &p.devices[0];
    let (mut a, _) = Space::create(
        Profile::ACCOUNT,
        &p.log,
        &d0.space,
        &[p.enc.public_key()],
        None,
    )
    .unwrap();
    let cy = [3u8; 32];
    let ops = vec![
        account::create_contact(&cy, "Cy", &[7u8; 32], Regard::default()),
        account::create_contact(&cy, "Cyril", &[8u8; 32], Regard::default()),
    ];
    a.write_entry(&p.log, &d0.space, ops, Some(10)).unwrap();
    assert_eq!(
        account::nodes_of(&account::contacts(a.state()), &cy).len(),
        2
    );
    let ops = account::contact_change(&a, &cy, &[(PETNAME, Some("C".into()))]);
    assert!(!ops
        .iter()
        .any(|o| matches!(o.body(), cardinal_space::SpaceOpBody::Delete { .. })));
    a.write_entry(&p.log, &d0.space, ops, Some(20)).unwrap();
    let all = account::contacts(a.state());
    let both = account::nodes_of(&all, &cy);
    assert_eq!(both.len(), 2, "a relationship was dropped");
    let mut spaces: Vec<[u8; 32]> = all
        .iter()
        .filter(|c| c.identity == cy)
        .map(|c| c.space)
        .collect();
    spaces.sort();
    assert_eq!(spaces, [[7u8; 32], [8u8; 32]]);
    assert!(all
        .iter()
        .filter(|c| c.identity == cy)
        .all(|c| c.petname == "C"));
}

/// A guardians node (`profiles.md#account`, kind 17) reads back as written,
/// and one not written as its table says names nobody.
#[test]
fn a_guardians_node_names_each_commitment() {
    let p = person(10, 0);
    let d0 = &p.devices[0];
    let (mut acct, _) = Space::create(
        Profile::ACCOUNT,
        &p.log,
        &d0.space,
        &[p.enc.public_key()],
        None,
    )
    .unwrap();
    let named = [([1u8; 32], [2u8; 32]), ([3; 32], [4; 32])];
    let bad = SpaceOp::create(
        NodeKind::Uint(account::GUARDIANS),
        ROOT,
        "",
        Record::new().with(1, [6u8; 32]).with(2, "Bo and Cy"),
    );
    let ops = vec![account::create_guardians(&[5; 32], &named), bad];
    acct.write(&p.log, &d0.space, ops, Some(7)).unwrap();
    let read = account::guardians_named(acct.state());
    assert_eq!(read.len(), 1);
    assert_eq!(
        (read[0].policy, read[0].named.as_slice(), read[0].made),
        ([5; 32], &named[..], Some(7))
    );
}

/// `profiles.md#mapping-to-a-disk-guidance` (D90): of the nodes of one name
/// in a folder, the one there longest keeps the name. A file brought back
/// from deleted arrives at its `restore`, and one moved in at its `move`,
/// so each gives way to what is there; and a successor, starting from the
/// canonical state, shows them as the space it succeeds did.
#[test]
fn what_comes_back_gives_way_to_what_is_there() {
    use cardinal_encoding::Value;
    use cardinal_space::entry::{derived_id, Succession};
    use cardinal_space::group::OWNER;
    use cardinal_space::{EpochKey, NodeId, State};
    use std::collections::HashMap;
    let p = person(24, 0);
    let d0 = &p.devices[0];
    let (mut a, _) = Space::create(
        Profile::FILES,
        &p.log,
        &d0.space,
        &[p.enc.public_key()],
        Some(1),
    )
    .unwrap();
    let write = |s: &mut Space, ops: Vec<SpaceOp>| -> NodeId {
        let (e, _) = s.write_entry(&p.log, &d0.space, ops, None).unwrap();
        derived_id(&e, 0)
    };
    let shown = |s: &Space, dir: &NodeId| -> HashMap<String, NodeId> {
        Files::new(s)
            .list(dir)
            .into_iter()
            .map(|e| (e.name, e.node))
            .collect()
    };
    let docs = write(&mut a, vec![files::create_folder(ROOT, "docs")]);
    let older = write(
        &mut a,
        vec![files::create_file(
            ROOT,
            "a.txt",
            &file(b"old"),
            0o644,
            None,
        )],
    );
    let away = write(
        &mut a,
        vec![files::create_file(
            docs,
            "b.txt",
            &file(b"away"),
            0o644,
            None,
        )],
    );
    write(&mut a, vec![SpaceOp::delete(older)]);
    let newer = write(
        &mut a,
        vec![files::create_file(
            ROOT,
            "a.txt",
            &file(b"new"),
            0o644,
            None,
        )],
    );
    let here = write(
        &mut a,
        vec![files::create_file(
            ROOT,
            "b.txt",
            &file(b"here"),
            0o644,
            None,
        )],
    );
    // Before: the one made first had the name, and the restore changes
    // that: the file already there keeps it.
    write(&mut a, vec![SpaceOp::restore(older)]);
    // moved in, a file gives way too, though it was made first
    write(&mut a, vec![SpaceOp::mv(away, ROOT, "b.txt")]);
    let want: HashMap<String, NodeId> = [
        ("a.txt", newer),
        ("a (2).txt", older),
        ("b.txt", here),
        ("b (2).txt", away),
        ("docs", docs),
    ]
    .into_iter()
    .map(|(n, id)| (n.to_owned(), id))
    .collect();
    assert_eq!(shown(&a, &ROOT), want);
    // a full recomputation gives the same
    let full = State::compute(Profile::FILES, a.dag(), &a.validity().valid);
    assert_eq!(full.canonical(), a.state().canonical());

    // The canonical state says the order of arrival where it is not that
    // of creation (field 12), and reads back the same.
    let canonical = a.state().canonical();
    let records: Vec<Value> = canonical.list(1).unwrap().to_vec();
    let field = |id: &NodeId, key: u64| {
        records
            .iter()
            .filter_map(Value::as_record)
            .find(|r| r.get(1).and_then(Value::as_bytes) == Some(&id[..]))
            .unwrap()
            .get(key)
            .and_then(Value::as_uint)
    };
    // made in the order docs, older, away, newer, here; arrived in the
    // order docs, newer, here, older (restored), away (moved)
    let order = |key| [docs, older, away, newer, here].map(|n| field(&n, key));
    assert_eq!(order(10), [0, 1, 2, 3, 4].map(Some));
    assert_eq!(order(12), [None, Some(3), Some(4), Some(1), Some(2)]);
    let back = State::from_canonical(Profile::FILES, &canonical).unwrap();
    assert_eq!(back.canonical(), canonical);

    // An arrival given equal to the rank is malformed: it is left out.
    let bad: Vec<Value> = records
        .iter()
        .map(|v| {
            let r = v.as_record().unwrap();
            match r.get(10).and_then(Value::as_uint) {
                Some(rank) if r.get(1).and_then(Value::as_bytes) == Some(&docs[..]) => {
                    Value::from(r.clone().with(12, rank))
                }
                _ => v.clone(),
            }
        })
        .collect();
    let bad = Record::new().with(0, 13u32).with(1, Value::list(bad));
    assert!(State::from_canonical(Profile::FILES, &bad).is_err());

    // The successor shows them as the space did.
    let from = Succession {
        succeeds: Some(a.id()),
        initial_state: Some(Record::new().with(1, a.state().root_hash())),
        cut: a.heads(),
        ..Succession::default()
    };
    let (mut s, _) = Space::create_successor(
        Profile::FILES,
        &from,
        EpochKey::generate(),
        back,
        &p.log,
        &d0.space,
        &[p.enc.public_key()],
        vec![SpaceOp::add_member(p.log.id(), OWNER)],
        Some(2),
    )
    .unwrap();
    s.set_identities([p.log.state()]);
    assert_eq!(shown(&s, &ROOT), want);
    // and what comes back there gives way to what was carried
    write(&mut s, vec![SpaceOp::delete(newer)]);
    write(&mut s, vec![SpaceOp::restore(newer)]);
    let names = shown(&s, &ROOT);
    assert_eq!(names["a.txt"], older);
    assert_eq!(names["a (2).txt"], newer);
    assert_eq!(names["b.txt"], here);
}

/// `spaces.md#distribution`: the wraps an entry carries are in random
/// order, so where the writer's own falls says nothing: not first, nor
/// anywhere else, every time. Each recipient still finds theirs.
#[test]
fn wraps_are_in_random_order() {
    use cardinal_space::EpochKey;
    let p = person(9, 0);
    let others: Vec<HybridKeyPair> = (0..7).map(|_| HybridKeyPair::generate()).collect();
    let mut recipients = vec![p.enc.public_key()];
    recipients.extend(others.iter().map(HybridKeyPair::public_key));
    let at = |sealed: &SealedEntry, keys: &HybridKeyPair| {
        let wraps = sealed.wraps().unwrap();
        assert_eq!(wraps.len(), 8);
        let opens = |w| EpochKey::open_wraps(std::slice::from_ref(w), &sealed.epoch(), &[keys]);
        let found: Vec<usize> = (0..8).filter(|i| opens(&wraps[*i]).is_some()).collect();
        assert_eq!(found.len(), 1, "{found:?}");
        found[0]
    };
    let (mut genesis_at, mut rotate_at) = (Vec::new(), Vec::new());
    for _ in 0..16 {
        let (mut s, genesis) = Space::create(
            Profile::FILES,
            &p.log,
            &p.devices[0].space,
            &recipients,
            None,
        )
        .unwrap();
        genesis_at.push(at(&genesis, &p.enc));
        assert!(others.iter().all(|k| at(&genesis, k) < 8));
        let (rotated, _) = s
            .rotate(&p.log, &p.devices[0].space, &recipients, Vec::new(), None)
            .unwrap();
        rotate_at.push(at(&rotated, &p.enc));
    }
    assert!(
        genesis_at.iter().any(|i| *i != genesis_at[0]),
        "{genesis_at:?}"
    );
    assert!(
        rotate_at.iter().any(|i| *i != rotate_at[0]),
        "{rotate_at:?}"
    );
}

/// D164 (`profiles.md#people-seen`): what a device saw of someone is kept
/// in the journal (D235), a person seen node with a seen as node for each name and
/// a seen in node for each group; keeping it again writes nothing, last
/// seen is written again only 24 hours after the latest the journal
/// holds, and first seen never.
#[test]
fn people_seen_are_kept_once_and_last_seen_daily() {
    use journal::{SeenGroup, SeenName, Sighting, LAST_SEEN_EVERY_MS};
    let p = person(51, 0);
    let d0 = &p.devices[0];
    let (mut a, _) = Space::create(
        Profile::JOURNAL,
        &p.log,
        &d0.space,
        &[p.enc.public_key()],
        None,
    )
    .unwrap();
    let (cy, group, adder) = ([3u8; 32], [7u8; 32], [8u8; 32]);
    let at = |t: u64, name: &str, seen_now: bool| Sighting {
        identity: cy,
        first_seen: t,
        last_seen: t,
        seen_now,
        names: vec![SeenName {
            name: name.into(),
            first_seen: t,
            how: journal::SEEN_HELLO,
        }],
        groups: vec![SeenGroup {
            space: group,
            added_by: Some(adder),
            first_seen: t,
        }],
    };
    let keep = |a: &mut Space, s: &Sighting, now: u64| -> usize {
        let entries = journal::seen_entries(a.state(), std::slice::from_ref(s), now, 96 * 1024);
        let n = entries.len();
        for ops in entries {
            a.write_entry(&p.log, &d0.space, ops, None).unwrap();
        }
        n
    };
    let t0 = 1_000_000;
    assert_eq!(keep(&mut a, &at(t0, "Cy", true), t0), 1);
    let seen = journal::people_seen(a.state());
    let cy_seen = &seen[&cy];
    assert_eq!(cy_seen.nodes.len(), 1);
    assert_eq!((cy_seen.first_seen, cy_seen.last_seen), (t0, t0));
    assert_eq!(cy_seen.names.len(), 1);
    assert_eq!(cy_seen.names[0].name, "Cy");
    assert_eq!(
        cy_seen.groups,
        [SeenGroup {
            space: group,
            added_by: Some(adder),
            first_seen: t0
        }]
    );
    // the same again, within the day: nothing is written
    let later = t0 + LAST_SEEN_EVERY_MS - 1;
    assert_eq!(keep(&mut a, &at(later, "Cy", true), later), 0);
    // a new name within the day: that name alone, last seen as it was
    assert_eq!(keep(&mut a, &at(later, "Cyril", true), later), 1);
    let cy_seen = &journal::people_seen(a.state())[&cy];
    assert_eq!((cy_seen.first_seen, cy_seen.last_seen), (t0, t0));
    let names: Vec<&str> = cy_seen.names.iter().map(|n| n.name.as_str()).collect();
    assert_eq!(names, ["Cy", "Cyril"]);
    assert_eq!(cy_seen.names[1].first_seen, later);
    assert_eq!(cy_seen.groups.len(), 1, "the group once");
    // a day after: last seen, and first seen as it was
    let day = t0 + LAST_SEEN_EVERY_MS;
    assert_eq!(keep(&mut a, &at(day, "Cy", true), day), 1);
    let cy_seen = &journal::people_seen(a.state())[&cy];
    assert_eq!((cy_seen.first_seen, cy_seen.last_seen), (t0, day));
    // seen in a group alone, not now: no last seen, however late
    let much_later = day + 10 * LAST_SEEN_EVERY_MS;
    assert_eq!(keep(&mut a, &at(much_later, "Cy", false), much_later), 0);
}

/// D164: two person seen nodes for one identity, made at once by two
/// devices, both count: the earliest first seen, the latest last seen, the
/// nodes under both; and a last seen set at once on two devices reads as
/// the latest. More is written under the lowest node.
#[test]
fn two_nodes_for_one_person_seen_both_count() {
    use journal::{SeenName, Sighting, LAST_SEEN_EVERY_MS};
    let p = person(52, 1);
    let (d0, d1) = (&p.devices[0], &p.devices[1]);
    let (mut a, genesis) = Space::create(
        Profile::JOURNAL,
        &p.log,
        &d0.space,
        &[p.enc.public_key()],
        None,
    )
    .unwrap();
    let enc1 = p.log.open_encryption_key(d1).unwrap();
    let genesis = SealedEntry::decode(&genesis.encode()).unwrap();
    let mut b = Space::open_genesis(&genesis, &[&enc1], Some(p.log.state())).unwrap();
    let cy = [3u8; 32];
    let saw = |t: u64, name: &str| Sighting {
        identity: cy,
        first_seen: t,
        last_seen: t,
        seen_now: true,
        names: vec![SeenName {
            name: name.into(),
            first_seen: t,
            how: journal::SEEN_INVITATION,
        }],
        groups: Vec::new(),
    };
    let keep = |s: &mut Space, d: &DeviceKeys, sight: &Sighting, now: u64| {
        for ops in journal::seen_entries(s.state(), std::slice::from_ref(sight), now, 96 * 1024) {
            s.write_entry(&p.log, &d.space, ops, None).unwrap();
        }
    };
    keep(&mut a, d0, &saw(100, "Cy"), 100);
    keep(&mut b, d1, &saw(50, "Cyril"), 50);
    sync(&a, &mut b, &enc1);
    sync(&b, &mut a, &p.enc);
    for st in [a.state(), b.state()] {
        let seen = journal::people_seen(st);
        let c = &seen[&cy];
        assert_eq!(c.nodes.len(), 2);
        assert_eq!((c.first_seen, c.last_seen), (50, 100));
        let names: Vec<&str> = c.names.iter().map(|n| n.name.as_str()).collect();
        assert_eq!(names, ["Cyril", "Cy"], "oldest first");
    }
    // nothing more to keep of what both saw
    assert!(journal::seen_entries(
        a.state(),
        &[saw(100, "Cy"), saw(50, "Cyril")],
        101,
        96 * 1024
    )
    .is_empty());
    // last seen, a day on, set at once on both: the latest is read
    let (ta, tb) = (100 + LAST_SEEN_EVERY_MS, 200 + LAST_SEEN_EVERY_MS);
    keep(&mut a, d0, &saw(ta, "Cy"), ta);
    keep(&mut b, d1, &saw(tb, "Cy"), tb);
    sync(&a, &mut b, &enc1);
    sync(&b, &mut a, &p.enc);
    let low = journal::people_seen(a.state())[&cy].nodes[0];
    assert_eq!(journal::people_seen(a.state())[&cy].last_seen, tb);
    assert_eq!(journal::people_seen(b.state())[&cy].last_seen, tb);
    // a new name goes under the lowest node
    keep(&mut a, d0, &saw(tb + 1, "C."), tb + 1);
    let under: Vec<_> = a
        .state()
        .children(&low)
        .into_iter()
        .filter(|n| n.field(1).and_then(|v| v.as_text()) == Some("C."))
        .collect();
    assert_eq!(under.len(), 1);
}

/// D164 (amended 2026-12-12, and moved to the journal by D235: `seen as` is
/// kind 2, `seen in` kind 3, and
/// a name came in a hello, an invitation, or on a card (D371)): a person seen node, or
/// one under it, that is not written as its table says is no record of
/// anything; a deleted one forgets the person
/// and what was under it.
#[test]
fn a_malformed_or_deleted_person_seen_is_read_as_nothing() {
    let p = person(53, 0);
    let d0 = &p.devices[0];
    let (mut a, _) = Space::create(
        Profile::JOURNAL,
        &p.log,
        &d0.space,
        &[p.enc.public_key()],
        None,
    )
    .unwrap();
    let seen = |who: Record| SpaceOp::create(NodeKind::Uint(journal::PERSON_SEEN), ROOT, "", who);
    let ops = vec![
        // no last seen
        seen(Record::new().with(1, [1u8; 32]).with(2, 5u64)),
        // an id too short
        seen(Record::new().with(1, [2u8; 8]).with(2, 5u64).with(3, 5u64)),
        // a time that is text
        seen(Record::new().with(1, [3u8; 32]).with(2, "5").with(3, 5u64)),
        // well made, with a name of an unknown how (4), one well made, a seen in
        // with a short id and one well made; and under it nodes of kinds 4
        // and 1, which are `read position` and `person seen`, never names or
        // groups seen
        seen(Record::new().with(1, [4u8; 32]).with(2, 5u64).with(3, 6u64)),
        SpaceOp::create_under(
            NodeKind::Uint(journal::SEEN_AS),
            3,
            "",
            Record::new().with(1, "Odd").with(2, 5u64).with(3, 4u64),
        ),
        SpaceOp::create_under(
            NodeKind::Uint(journal::SEEN_AS),
            3,
            "",
            Record::new().with(1, "Dee").with(2, 5u64).with(3, 1u64),
        ),
        SpaceOp::create_under(
            NodeKind::Uint(journal::SEEN_IN),
            3,
            "",
            Record::new().with(1, [7u8; 16]).with(3, 5u64),
        ),
        SpaceOp::create_under(
            NodeKind::Uint(journal::SEEN_IN),
            3,
            "",
            Record::new().with(1, [9u8; 32]).with(3, 7u64),
        ),
        SpaceOp::create_under(
            NodeKind::Uint(journal::READ_POSITION),
            3,
            "",
            Record::new().with(1, "Self").with(2, 5u64).with(3, 1u64),
        ),
        SpaceOp::create_under(
            NodeKind::Uint(journal::PERSON_SEEN),
            3,
            "",
            Record::new().with(1, [8u8; 32]).with(3, 5u64),
        ),
    ];
    let (made, _) = a.write_entry(&p.log, &d0.space, ops, None).unwrap();
    let seen = journal::people_seen(a.state());
    assert_eq!(seen.keys().collect::<Vec<_>>(), [&[4u8; 32]]);
    let d = &seen[&[4u8; 32]];
    assert_eq!((d.first_seen, d.last_seen), (5, 6));
    assert_eq!(d.names.len(), 1);
    assert_eq!(d.names[0].name, "Dee");
    assert_eq!(d.groups.len(), 1);
    assert_eq!((d.groups[0].space, d.groups[0].first_seen), ([9u8; 32], 7));
    let node = files::created_node(&made, 3);
    a.write_entry(&p.log, &d0.space, vec![SpaceOp::delete(node)], None)
        .unwrap();
    assert!(journal::people_seen(a.state()).is_empty());
}

/// D237 (`profiles.md#read-positions`): the person's read position in a
/// space is a node in the journal; two made at once by two devices both
/// count, and moving the position sets every one of them. Field 2 left
/// out, everything shown of that space is read; a value that is not a node
/// id is no position.
#[test]
fn two_read_positions_for_one_space_both_count() {
    let p = person(54, 1);
    let (d0, d1) = (&p.devices[0], &p.devices[1]);
    let (mut a, genesis) = Space::create(
        Profile::JOURNAL,
        &p.log,
        &d0.space,
        &[p.enc.public_key()],
        None,
    )
    .unwrap();
    let enc1 = p.log.open_encryption_key(d1).unwrap();
    let genesis = SealedEntry::decode(&genesis.encode()).unwrap();
    let mut b = Space::open_genesis(&genesis, &[&enc1], Some(p.log.state())).unwrap();
    let (group, other) = ([5u8; 32], [6u8; 32]);
    assert!(journal::read_positions(a.state(), &group).is_empty());
    let ops = journal::position_ops(a.state(), &group, Some([1; 16]));
    a.write_entry(&p.log, &d0.space, ops, None).unwrap();
    let ops = journal::position_ops(b.state(), &group, Some([2; 16]));
    b.write_entry(&p.log, &d1.space, ops, None).unwrap();
    sync(&a, &mut b, &enc1);
    sync(&b, &mut a, &p.enc);
    for st in [a.state(), b.state()] {
        assert_eq!(
            journal::read_positions(st, &group),
            [Some([1; 16]), Some([2; 16])]
        );
        assert!(journal::read_positions(st, &other).is_empty());
    }
    // moved: every node set, one position read
    let ops = journal::position_ops(a.state(), &group, Some([3; 16]));
    assert_eq!(ops.len(), 2);
    a.write_entry(&p.log, &d0.space, ops, None).unwrap();
    assert_eq!(journal::read_positions(a.state(), &group), [Some([3; 16])]);
    // everything shown read: field 2 cleared
    let ops = journal::position_ops(a.state(), &group, None);
    a.write_entry(&p.log, &d0.space, ops, None).unwrap();
    assert_eq!(journal::read_positions(a.state(), &group), [None]);
    // a node whose field 2 is no node id stands for nothing
    let bad = SpaceOp::create(
        NodeKind::Uint(journal::READ_POSITION),
        ROOT,
        "read",
        Record::new().with(1, other).with(2, "the last one"),
    );
    a.write_entry(&p.log, &d0.space, vec![bad], None).unwrap();
    assert!(journal::read_positions(a.state(), &other).is_empty());
    let all = journal::all_positions(a.state());
    assert_eq!(all.keys().collect::<Vec<_>>(), [&group, &other]);
}

/// D251 (`profiles.md#account`, "A successor takes its place"): a device
/// that follows a successor writes the journal's read position for the old
/// space for the successor, where the journal holds none for it; where it
/// holds one, nothing.
#[test]
fn a_successor_takes_the_read_position() {
    let p = person(56, 0);
    let d0 = &p.devices[0];
    let (mut j, _) = Space::create(
        Profile::JOURNAL,
        &p.log,
        &d0.space,
        &[p.enc.public_key()],
        None,
    )
    .unwrap();
    let (old, new, none) = ([5u8; 32], [6u8; 32], [7u8; 32]);
    assert!(journal::successor_position_ops(j.state(), &none, &new).is_empty());
    let ops = journal::position_ops(j.state(), &old, Some([1; 16]));
    j.write_entry(&p.log, &d0.space, ops, None).unwrap();
    let ops = journal::successor_position_ops(j.state(), &old, &new);
    assert_eq!(ops.len(), 1);
    j.write_entry(&p.log, &d0.space, ops, None).unwrap();
    assert_eq!(journal::read_positions(j.state(), &new), [Some([1; 16])]);
    // the successor has one now: following again writes nothing
    let ops = journal::position_ops(j.state(), &old, Some([2; 16]));
    j.write_entry(&p.log, &d0.space, ops, None).unwrap();
    assert!(journal::successor_position_ops(j.state(), &old, &new).is_empty());
    assert_eq!(journal::read_positions(j.state(), &new), [Some([1; 16])]);
}

/// `profiles.md#journal`: two journals named at once are both read; the
/// next writer copies into the one kept what it lacks of the other, and a
/// copy into a fresh journal holds the whole current state. Copying again
/// writes nothing.
#[test]
fn a_copy_gives_one_journal_what_the_other_holds() {
    use journal::{SeenGroup, SeenName, Sighting};
    let p = person(55, 0);
    let d0 = &p.devices[0];
    let new = |t| {
        Space::create(
            Profile::JOURNAL,
            &p.log,
            &d0.space,
            &[p.enc.public_key()],
            Some(t),
        )
        .unwrap()
        .0
    };
    let (mut kept, mut other) = (new(1), new(2));
    let saw = |who: u8, t: u64, name: &str, group: Option<u8>| Sighting {
        identity: [who; 32],
        first_seen: t,
        last_seen: t,
        seen_now: true,
        names: vec![SeenName {
            name: name.into(),
            first_seen: t,
            how: journal::SEEN_HELLO,
        }],
        groups: group
            .map(|g| SeenGroup {
                space: [g; 32],
                added_by: None,
                first_seen: t,
            })
            .into_iter()
            .collect(),
    };
    let write = |s: &mut Space, entries: Vec<Vec<SpaceOp>>| {
        for ops in entries {
            s.write_entry(&p.log, &d0.space, ops, None).unwrap();
        }
    };
    let e = journal::seen_entries(kept.state(), &[saw(3, 100, "Cy", None)], 100, 96 * 1024);
    write(&mut kept, e);
    let e = journal::seen_entries(
        other.state(),
        &[saw(3, 50, "Cyril", Some(7)), saw(4, 60, "Dee", None)],
        60,
        96 * 1024,
    );
    write(&mut other, e);
    let e = journal::position_ops(kept.state(), &[5; 32], Some([1; 16]));
    write(&mut kept, vec![e]);
    let e = journal::position_ops(other.state(), &[5; 32], Some([2; 16]));
    write(&mut other, vec![e]);
    let e = journal::position_ops(other.state(), &[6; 32], None);
    write(&mut other, vec![e]);
    let copy = journal::copy_entries(&[other.state()], kept.state(), 96 * 1024);
    assert!(!copy.is_empty());
    write(&mut kept, copy);
    let seen = journal::people_seen(kept.state());
    assert_eq!(seen.keys().collect::<Vec<_>>(), [&[3; 32], &[4; 32]]);
    let cy = &seen[&[3; 32]];
    assert_eq!(cy.nodes.len(), 1, "under the node it had");
    assert_eq!((cy.first_seen, cy.last_seen), (50, 100));
    let names: Vec<&str> = cy.names.iter().map(|n| n.name.as_str()).collect();
    assert_eq!(names, ["Cyril", "Cy"]);
    assert_eq!(cy.groups.len(), 1);
    assert_eq!(
        journal::read_positions(kept.state(), &[5; 32]),
        [Some([1; 16]), Some([2; 16])]
    );
    assert_eq!(journal::read_positions(kept.state(), &[6; 32]), [None]);
    assert!(journal::copy_entries(&[other.state()], kept.state(), 96 * 1024).is_empty());
    // into a fresh journal: everything both hold, in small entries too
    let mut fresh = new(3);
    let copy = journal::copy_entries(&[kept.state(), other.state()], fresh.state(), 200);
    assert!(copy.len() > 1, "{}", copy.len());
    write(&mut fresh, copy);
    let no_nodes = |mut m: std::collections::BTreeMap<[u8; 32], journal::PersonSeen>| {
        m.values_mut().for_each(|p| p.nodes.clear());
        m
    };
    assert_eq!(
        no_nodes(journal::people_seen(fresh.state())),
        no_nodes(seen)
    );
    assert_eq!(
        journal::all_positions(fresh.state()),
        journal::all_positions(kept.state())
    );
}

/// `profiles.md#journal`, "Starting it again": the account lists the new
/// journal with a space node, its journal node names it in place of the
/// old, and the old one's space node goes; with two named at once, the one
/// dropped loses its journal node and its space node.
#[test]
fn the_account_names_one_journal_again() {
    let p = person(56, 0);
    let d0 = &p.devices[0];
    let (mut a, _) = Space::create(
        Profile::ACCOUNT,
        &p.log,
        &d0.space,
        &[p.enc.public_key()],
        None,
    )
    .unwrap();
    let (j1, j2, j3) = ([1u8; 32], [2u8; 32], [3u8; 32]);
    let ops = vec![
        account::create_space(&j1, "Journal"),
        account::create_journal(&j1),
        account::create_space(&j2, "Journal"),
        account::create_journal(&j2),
    ];
    a.write_entry(&p.log, &d0.space, ops, None).unwrap();
    let named = account::journals(a.state());
    assert_eq!(named.len(), 2);
    let kept = named[0].1[0];
    let dropped = if kept == j1 { j2 } else { j1 };
    let ops = account::journals_dropped_ops(a.state(), &kept, &[dropped]);
    a.write_entry(&p.log, &d0.space, ops, None).unwrap();
    assert_eq!(account::journals(a.state()), [(named[0].0, vec![kept])]);
    assert!(account::space_nodes(a.state(), &dropped).is_empty());
    assert_eq!(account::space_nodes(a.state(), &kept).len(), 1);
    // started again
    let ops = account::journal_replaced_ops(a.state(), &j3);
    a.write_entry(&p.log, &d0.space, ops, None).unwrap();
    assert_eq!(account::journals(a.state()), [(named[0].0, vec![j3])]);
    assert!(account::space_nodes(a.state(), &kept).is_empty());
    assert_eq!(account::space_nodes(a.state(), &j3).len(), 1);
    let listed: Vec<_> = account::spaces(a.state())
        .into_iter()
        .map(|s| s.space)
        .collect();
    assert_eq!(listed, [j3]);
}

/// D212 (`spaces.md#after-a-loss-the-person-reviews-each-space`): a lost
/// device's messages are set aside, and shown marked, never hidden; the
/// person's review keeps what was theirs in a `keep` marked reviewed
/// (field 3), and what it leaves out is still set aside, now theirs to
/// call not theirs. A `keep` not marked reviewed is no review.
#[test]
fn a_review_keeps_what_was_theirs_and_marks_the_rest() {
    let mut ana = person(31, 1);
    let bo = person(32, 0);
    let (mut a, _) = Space::create_with(
        Profile::RELATIONSHIP,
        &ana.log,
        &ana.devices[0].space,
        &[ana.enc.public_key(), bo.enc.public_key()],
        relationship::genesis_ops(ana.log.id(), bo.log.id()),
        None,
    )
    .unwrap();
    a.set_identities([ana.log.state(), bo.log.state()]);
    let c = relationship::conversation(&a).unwrap();
    let phone = &ana.devices[1];
    let say = |a: &mut Space, log: &IdentityLog, text: &str| {
        a.write(
            log,
            &phone.space,
            vec![relationship::create_message(c, text)],
            Some(1),
        )
        .unwrap();
        *a.dag().log_order().last().unwrap()
    };
    let mine = say(&mut a, &ana.log, "mine");
    let theirs = say(&mut a, &ana.log, "not mine");
    assert_eq!(relationship::messages(&a).len(), 2);
    assert!(relationship::set_aside_messages(&a).is_empty());
    // the phone is lost: what it wrote that nothing witnessed is set aside
    ana.log
        .remove_lost_key(&ana.devices[0].signing, &phone.key())
        .unwrap();
    a.set_identities([ana.log.state(), bo.log.state()]);
    assert!(relationship::messages(&a).is_empty());
    let aside: Vec<String> = relationship::set_aside_messages(&a)
        .into_iter()
        .map(|m| m.text)
        .collect();
    assert_eq!(aside, ["mine", "not mine"]);
    assert!(a.reviewed_keys(&ana.log.id()).is_empty());
    // a keep not marked reviewed keeps, and is no review
    let laptop = &ana.devices[0];
    a.write(
        &ana.log,
        &laptop.space,
        vec![SpaceOp::keep(phone.space_key(), &[mine])],
        None,
    )
    .unwrap();
    assert!(a.validity().is_valid(&mine));
    assert!(a.reviewed_keys(&ana.log.id()).is_empty());
    // the review: "not me from here" at the second
    let (last, _) = a
        .write_entry(
            &ana.log,
            &laptop.space,
            vec![SpaceOp::keep_as(phone.space_key(), &[mine], true)],
            None,
        )
        .unwrap();
    let written = a.entry(&last).unwrap();
    assert!(written.ops().iter().any(|o| matches!(
        o.body(),
        cardinal_space::SpaceOpBody::Keep { reviewed: true, .. }
    )));
    assert_eq!(
        a.reviewed_keys(&ana.log.id()),
        std::collections::HashSet::from([phone.space_key()])
    );
    let shown: Vec<String> = relationship::messages(&a)
        .into_iter()
        .map(|m| m.text)
        .collect();
    assert_eq!(shown, ["mine"]);
    let aside = relationship::set_aside_messages(&a);
    assert_eq!(aside.len(), 1);
    assert_eq!(aside[0].text, "not mine");
    assert_eq!(aside[0].entry, theirs);
}

/// An entry of `ops` signed as `p`'s device 0 would, on the heads of
/// `space`, and taken in as if it had come from elsewhere: what a writer
/// that does not go through [`Space::write`] puts in a space.
fn written_raw(space: &mut Space, p: &Person, ops: Vec<SpaceOp>) -> cardinal_identity::EntryId {
    use cardinal_space::SpaceEntryBuilder;
    let d0 = &p.devices[0];
    let e = SpaceEntryBuilder::new(
        space.id(),
        &space.heads(),
        p.log.id(),
        space.head_of(&p.log, &d0.space),
        space.current_epoch().unwrap(),
    )
    .ops(ops)
    .in_suite(space.space_suite())
    .sign(&d0.space)
    .unwrap();
    let id = e.id();
    space.insert_entry(e);
    id
}

/// D264 (`state.md#nodes`): of the kinds the core profiles define, only a
/// folder, a file and a link have a name. A `create` or `move` that gives
/// any other the name it is not, the empty text, violates the profile, so
/// its entry is not accepted for state, as a whole. A kind the profile
/// does not define is not held to it.
#[test]
fn only_folders_files_and_links_have_names() {
    let p = person(7, 0);
    let d0 = &p.devices[0];
    let (mut acct, _) = Space::create(
        Profile::ACCOUNT,
        &p.log,
        &d0.space,
        &[p.enc.public_key()],
        None,
    )
    .unwrap();
    let named = SpaceOp::create(
        NodeKind::Uint(account::SETTING),
        ROOT,
        "setting",
        Record::new().with(1, "a").with(2, true),
    );
    let unnamed = SpaceOp::create(
        NodeKind::Uint(account::SETTING),
        ROOT,
        "",
        Record::new().with(1, "b").with(2, true),
    );
    let e = written_raw(&mut acct, &p, vec![unnamed.clone(), named]);
    assert!(!acct.state().is_accepted(&e), "the whole entry");
    assert!(account::settings(acct.state()).is_empty());
    let e = written_raw(&mut acct, &p, vec![unnamed]);
    assert!(acct.state().is_accepted(&e));
    let setting = files::created_node(&e, 0);
    // a `move` that names it
    let e = written_raw(&mut acct, &p, vec![SpaceOp::mv(setting, ROOT, "here")]);
    assert!(!acct.state().is_accepted(&e));
    let e = written_raw(&mut acct, &p, vec![SpaceOp::mv(setting, ROOT, "")]);
    assert!(acct.state().is_accepted(&e));
    // a kind the account profile does not define may have one
    let odd = SpaceOp::create(NodeKind::Uint(999), ROOT, "mine", Record::new());
    let e = written_raw(&mut acct, &p, vec![odd]);
    assert!(acct.state().is_accepted(&e));

    // in a relationship, a shared folder's folder and file have names; a
    // message has none
    let (mut rel, _) = Space::create_with(
        Profile::RELATIONSHIP,
        &p.log,
        &d0.space,
        &[p.enc.public_key()],
        relationship::genesis_ops(p.log.id(), [8; 32]),
        None,
    )
    .unwrap();
    let shared = files::Kinds::SHARED;
    let folder = SpaceOp::create(NodeKind::Uint(shared.folder), ROOT, "Trip", Record::new());
    let e = written_raw(&mut rel, &p, vec![folder]);
    assert!(rel.state().is_accepted(&e));
    let conversation = relationship::conversation(&rel).unwrap();
    let message = SpaceOp::create(
        NodeKind::Uint(relationship::MESSAGE),
        conversation,
        "message",
        Record::new().with(1, "hi").with(15, 1u64),
    );
    let e = written_raw(&mut rel, &p, vec![message]);
    assert!(!rel.state().is_accepted(&e));

    // nor do a journal's nodes
    let (mut journal, _) = Space::create(
        cardinal_space::journal::JOURNAL,
        &p.log,
        &d0.space,
        &[p.enc.public_key()],
        None,
    )
    .unwrap();
    let seen = SpaceOp::create(
        NodeKind::Uint(journal::PERSON_SEEN),
        ROOT,
        "seen",
        Record::new().with(1, [3u8; 32]),
    );
    let e = written_raw(&mut journal, &p, vec![seen]);
    assert!(!journal.state().is_accepted(&e));
    // a setting among them (kind 5, D301)
    let named = SpaceOp::create(
        NodeKind::Uint(5),
        ROOT,
        "setting",
        Record::new().with(1, "a").with(2, true),
    );
    let e = written_raw(&mut journal, &p, vec![named]);
    assert!(!journal.state().is_accepted(&e));
    assert!(journal::settings_starting(journal.state(), "").is_empty());
}

/// D264: whatever name a caller gives a node of a core kind that has
/// none, the service writes the empty one, in a `create` and a `move`, in
/// a genesis and after it. A folder keeps its name.
#[test]
fn the_service_writes_the_empty_name_for_core_kinds_but_folders_files_and_links() {
    let p = person(9, 0);
    let d0 = &p.devices[0];
    let name_of = |space: &Space, e: &cardinal_identity::EntryId, i: usize| {
        let op = &space.entry(e).unwrap().ops()[i];
        op.record().text(3).unwrap().to_owned()
    };
    let (mut acct, _) = Space::create(
        Profile::ACCOUNT,
        &p.log,
        &d0.space,
        &[p.enc.public_key()],
        None,
    )
    .unwrap();
    let (e, _) = acct
        .write_entry(
            &p.log,
            &d0.space,
            vec![account::create_setting("a", true)],
            None,
        )
        .unwrap();
    assert!(acct.state().is_accepted(&e));
    assert_eq!(name_of(&acct, &e, 0), "");
    let setting = files::created_node(&e, 0);
    let (e, _) = acct
        .write_entry(
            &p.log,
            &d0.space,
            vec![SpaceOp::mv(setting, ROOT, "x")],
            None,
        )
        .unwrap();
    assert!(acct.state().is_accepted(&e));
    assert_eq!(name_of(&acct, &e, 0), "");

    // a group's genesis: its conversation node
    let (group, _) = Space::create_with(
        cardinal_space::group::GROUP,
        &p.log,
        &d0.space,
        &[p.enc.public_key()],
        cardinal_space::group::genesis_ops(p.log.id(), "Club"),
        None,
    )
    .unwrap();
    let g = group.dag().log_order()[0];
    assert_eq!(name_of(&group, &g, 2), "");

    // a folder keeps its name
    let (mut fs, _) = Space::create(
        Profile::FILES,
        &p.log,
        &d0.space,
        &[p.enc.public_key()],
        None,
    )
    .unwrap();
    let (e, _) = fs
        .write_entry(
            &p.log,
            &d0.space,
            vec![files::Kinds::FILES.create_folder(ROOT, "Trip")],
            None,
        )
        .unwrap();
    assert_eq!(name_of(&fs, &e, 0), "Trip");
}

/// How many copies a person wants (`blobs.md#how-many-copies`, D329): two
/// settings and a field of a space's node. A malformed value counts as not
/// written, the largest of several counts, and a successor keeps its
/// predecessor's number.
#[test]
fn how_many_copies_a_person_asked_for() {
    let p = person(6, 0);
    let d0 = &p.devices[0];
    let (mut acct, _) = Space::create(
        Profile::ACCOUNT,
        &p.log,
        &d0.space,
        &[p.enc.public_key()],
        None,
    )
    .unwrap();
    let write = |acct: &mut Space, ops: Vec<SpaceOp>| {
        acct.write(&p.log, &d0.space, ops, None).unwrap();
    };
    let asked = |acct: &Space| {
        let c = account::copies_asked(acct.state());
        (c.copies, c.away)
    };
    assert_eq!(asked(&acct), (None, None));
    // 0 copies and a text are malformed; 0 away is a number like any other
    let malformed = [
        account::create_setting(account::COPIES, 0u64),
        account::create_setting(account::COPIES, "3"),
        account::create_setting(account::COPIES_AWAY, 0u64),
    ];
    write(&mut acct, malformed.to_vec());
    assert_eq!(asked(&acct), (None, Some(0)));
    // two devices that each made one: the largest counts, and the next
    // change leaves one node
    write(
        &mut acct,
        vec![account::create_setting(account::COPIES, 2u64)],
    );
    write(
        &mut acct,
        vec![account::create_setting(account::COPIES, 3u64)],
    );
    assert_eq!(asked(&acct), (Some(3), Some(0)));
    let ops = account::set_copies_ops(acct.state(), account::COPIES, Some(1));
    write(&mut acct, ops);
    assert_eq!(asked(&acct), (Some(1), Some(0)));
    let named = |acct: &Space| account::settings_starting(acct.state(), account::COPIES).len();
    assert_eq!(named(&acct), 2, "one of each name");
    let ops = account::set_copies_ops(acct.state(), account::COPIES, None);
    write(&mut acct, ops);
    assert_eq!(asked(&acct), (None, Some(0)));

    let (old, new) = ([1u8; 32], [2u8; 32]);
    write(&mut acct, vec![account::create_space(&old, "Club")]);
    assert_eq!(account::space_copies(acct.state(), &old), None);
    let node = account::space_nodes(acct.state(), &old)[0];
    let keep = |n: u64| vec![account::set_field(node, account::SPACE_COPIES, n)];
    write(&mut acct, keep(0));
    assert_eq!(account::space_copies(acct.state(), &old), None);
    write(&mut acct, keep(2));
    let follow = account::successor_ops(acct.state(), &old, &new, "Club");
    write(&mut acct, follow);
    assert_eq!(account::space_copies(acct.state(), &new), Some(2));
    let set = |acct: &Space, v| account::set_space_copies_ops(acct.state(), &new, v);
    let ops = set(&acct, Some(3));
    write(&mut acct, ops);
    assert_eq!(account::space_copies(acct.state(), &new), Some(3));
    let ops = set(&acct, None);
    write(&mut acct, ops);
    assert_eq!(account::space_copies(acct.state(), &new), None);
    let nowhere = account::set_space_copies_ops(acct.state(), &[9; 32], Some(2));
    assert!(nowhere.is_empty(), "a space the account does not list");
}

/// D370 (`profiles.md#account`, "What the person calls a space"): a name
/// set counts before one a node was made with, wherever along the
/// succession it was set, and of several the one written last by its time;
/// a rename afterwards stands whatever clock the others had.
#[test]
fn a_renamed_space_keeps_its_name_on_every_device_and_in_its_successor() {
    let p = person(12, 1);
    let (d0, d1) = (&p.devices[0], &p.devices[1]);
    let (mut a, genesis) = Space::create(
        Profile::ACCOUNT,
        &p.log,
        &d0.space,
        &[p.enc.public_key()],
        None,
    )
    .unwrap();
    let enc1 = p.log.open_encryption_key(d1).unwrap();
    let genesis = SealedEntry::decode(&genesis.encode()).unwrap();
    let mut b = Space::open_genesis(&genesis, &[&enc1], Some(p.log.state())).unwrap();
    let write = |s: &mut Space, d: &DeviceKeys, ops: Vec<SpaceOp>, t: u64| {
        if !ops.is_empty() {
            s.write_entry(&p.log, &d.space, ops, Some(t)).unwrap();
        }
    };
    let called = |s: &Space, id: [u8; 32]| account::space_names(s).remove(&id).unwrap();
    let (old, new, last) = ([1u8; 32], [2u8; 32], [4u8; 32]);
    write(&mut a, d0, vec![account::create_space(&old, "List")], 10);
    sync(&a, &mut b, &enc1);

    // one device follows the space into its successor while the other,
    // which has not, renames it: the successor goes by the new name
    let follow = account::successor_ops(a.state(), &old, &new, "");
    write(&mut a, d0, follow, 30);
    let ops = account::rename_space_ops(&b, &old, "Groceries");
    assert_eq!(ops.len(), 1);
    write(&mut b, d1, ops, 20);
    assert_eq!(called(&a, new), "List");
    sync(&a, &mut b, &enc1);
    sync(&b, &mut a, &p.enc);
    for s in [&a, &b] {
        assert_eq!((called(s, old), called(s, new)), {
            ("Groceries".into(), "Groceries".into())
        });
        assert!(account::rename_space_ops(s, &new, "Groceries").is_empty());
    }

    // renamed on both at once: the later one, on both; and the next rename
    // stands, though that device's clock is far behind
    let ops = account::rename_space_ops(&a, &new, "Food");
    write(&mut a, d0, ops, 5_000);
    let ops = account::rename_space_ops(&b, &new, "Shop");
    write(&mut b, d1, ops, 4_000);
    sync(&a, &mut b, &enc1);
    sync(&b, &mut a, &p.enc);
    assert_eq!([called(&a, new), called(&b, new)], ["Food", "Food"]);
    let ops = account::rename_space_ops(&b, &new, "Market");
    write(&mut b, d1, ops, 40);
    sync(&b, &mut a, &p.enc);
    assert_eq!([called(&a, new), called(&b, new)], ["Market", "Market"]);

    // followed again, it goes on; and a second node for it, made at once
    // on another device, does not bring a name back
    let follow = account::successor_ops(a.state(), &new, &last, "");
    write(&mut a, d0, follow, 50);
    assert_eq!(called(&a, last), "Market");
    let ops = account::rename_space_ops(&a, &last, "Mine");
    write(&mut a, d0, ops, 60);
    write(
        &mut b,
        d1,
        vec![account::create_space(&last, "List")],
        9_000,
    );
    sync(&a, &mut b, &enc1);
    sync(&b, &mut a, &p.enc);
    assert_eq!([called(&a, last), called(&b, last)], ["Mine", "Mine"]);

    // one the account does not list is listed by it; one said no to has no
    // name
    let ops = account::rename_space_ops(&a, &[5; 32], "Found");
    write(&mut a, d0, ops, 70);
    assert_eq!(called(&a, [5; 32]), "Found");
    write(
        &mut a,
        d0,
        vec![account::create_declined(&[6; 32], "No")],
        80,
    );
    assert!(!account::space_names(&a).contains_key(&[6; 32]));
}
