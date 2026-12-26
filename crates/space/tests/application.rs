//! Application documents in a space (`profiles.md#applications-normative`):
//! the document node of its one application in the genesis (D105); a
//! document node used only when its hash is its name; and
//! the writer's checks of what a program asks to write. State never
//! depends on any of it.

use cardinal_crypto::{HybridKeyPair, RecoveryPhrase};
use cardinal_encoding::{Record, Value};
use cardinal_identity::{Created, DeviceKeys, IdentityLog};
use cardinal_space::application::{self, Document, Family, DOCUMENT_NODE};
use cardinal_space::{NodeKind, Profile, Space, SpaceOp, ROOT};

fn field(key: u64, name: &str, ty: u64) -> Value {
    Value::Record(Record::new().with(1, key).with(2, name).with(3, ty))
}

fn kind(n: u64, name: &str, under: Value, owned: bool, fields: Vec<Value>) -> Value {
    Value::Record(
        Record::new()
            .with(1, n)
            .with(2, name)
            .with(3, Value::list([under]))
            .with_opt(4, owned.then_some(true))
            .with(5, Value::List(fields)),
    )
}

fn document(title: &str, kinds: Vec<Value>) -> Document {
    let r = Record::new()
        .with(0, 14u64)
        .with(1, title)
        .with(2, "For the tests")
        .with(4, Record::new().with(1, true).with(2, 1u64))
        .with(5, Value::List(kinds))
        .with(6, "Words.\n");
    Document::parse(&r.encode()).unwrap()
}

fn root() -> Document {
    document(
        "Notes",
        vec![
            kind(
                1,
                "note",
                Value::from(0u64),
                false,
                vec![field(1, "text", 1), field(2, "count", 2)],
            ),
            kind(
                2,
                "mark",
                Value::from(1u64),
                true,
                vec![field(1, "text", 1)],
            ),
        ],
    )
}

/// Another application, of one kind.
fn other() -> Document {
    document(
        "Tags",
        vec![kind(
            1,
            "tag",
            Value::from(0u64),
            false,
            vec![field(1, "text", 1)],
        )],
    )
}

struct Ana {
    log: IdentityLog,
    dev: DeviceKeys,
    space: Space,
}

fn ana(root: &Document) -> Ana {
    let dev = DeviceKeys::generate();
    let Created {
        log, encryption, ..
    } = IdentityLog::create_with(
        RecoveryPhrase::from_entropy(&[3; 32]),
        &dev,
        HybridKeyPair::generate(),
    )
    .unwrap();
    let genesis = vec![
        SpaceOp::add_member(log.id(), cardinal_space::group::OWNER),
        SpaceOp::from_record(application::document_node(root)),
    ];
    let (space, _) = Space::create_with(
        Profile::Named(root.name),
        &log,
        &dev.space,
        &[encryption.public_key()],
        genesis,
        None,
    )
    .unwrap();
    Ana { log, dev, space }
}

impl Ana {
    fn write(&mut self, ops: Vec<Record>) -> cardinal_identity::EntryId {
        let ops = ops.into_iter().map(SpaceOp::from_record).collect();
        let (id, _) = self
            .space
            .write_entry(&self.log, &self.dev.space, ops, None)
            .unwrap();
        id
    }

    fn doc_nodes(&self) -> usize {
        self.space
            .state()
            .nodes()
            .filter(|n| n.kind == NodeKind::Uint(DOCUMENT_NODE) && !n.deleted)
            .count()
    }
}

fn create(kind: Value, parent: Value, fields: Record) -> Record {
    Record::new()
        .with(0, 32u64)
        .with(1, kind)
        .with(2, parent)
        .with(3, "n")
        .with(4, fields)
}

#[test]
fn the_root_s_document_is_in_the_genesis_and_used_when_its_hash_matches() {
    let root = root();
    let mut a = ana(&root);
    let held = application::documents_in(a.space.state());
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].name, root.name);
    // a document node whose bytes are not the name it stands for is
    // in the state, and used by nobody
    let other = other();
    let lie = Record::new()
        .with(0, 32u64)
        .with(1, DOCUMENT_NODE)
        .with(2, ROOT)
        .with(3, "lie")
        .with(
            4,
            Record::new()
                .with(1, root.name)
                .with(2, other.bytes.clone()),
        );
    a.write(vec![lie]);
    assert_eq!(a.doc_nodes(), 2, "it is in the state like any node");
    let held = application::documents_in(a.space.state());
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].bytes, root.bytes);
}

#[test]
fn the_writer_s_service_refuses_what_its_documents_do_not_allow() {
    let root = root();
    let family = Family::new(vec![root.clone()]).unwrap();
    let mut a = ana(&root);
    let me = a.log.id();
    let check = |a: &Ana, ops: Vec<Record>| application::check(&family, a.space.state(), &me, &ops);
    // a kind no document declares
    let r = check(
        &a,
        vec![create(Value::from(9u64), Value::from(ROOT), Record::new())],
    )
    .unwrap_err();
    assert_eq!(r.at, 0);
    assert!(r.why.contains("kind"), "{}", r.why);
    // a field of the wrong type, and one not declared
    let r = check(
        &a,
        vec![create(
            Value::from(1u64),
            Value::from(ROOT),
            Record::new().with(2, "x"),
        )],
    );
    assert!(r.is_err());
    let r = check(
        &a,
        vec![create(
            Value::from(1u64),
            Value::from(ROOT),
            Record::new().with(7, "x"),
        )],
    );
    assert!(r.is_err());
    // a mark goes under a note, not under the root; and is made the
    // author's own by the service
    assert!(check(
        &a,
        vec![create(Value::from(2u64), Value::from(ROOT), Record::new())]
    )
    .is_err());
    let ops = vec![
        create(
            Value::from(1u64),
            Value::from(ROOT),
            Record::new().with(1, "hi"),
        ),
        create(Value::from(2u64), Value::from(0u64), Record::new()),
    ];
    let ok = check(&a, ops).unwrap();
    assert_eq!(
        ok[1]
            .get(4)
            .and_then(|v| v.as_record())
            .and_then(|r| r.get(15)),
        Some(&Value::from(1u64))
    );
    // the second op names the first by index: only an earlier one
    let r = check(
        &a,
        vec![create(Value::from(2u64), Value::from(0u64), Record::new())],
    )
    .unwrap_err();
    assert_eq!(r.at, 0);
    // a control op is never a program's
    let leave = SpaceOp::leave().record().clone();
    assert!(check(&a, vec![leave]).is_err());
    // a node it does not know: neither set nor deleted
    let odd = a.write(vec![create(
        Value::from(7u64),
        Value::from(ROOT),
        Record::new(),
    )]);
    let odd = cardinal_space::entry::derived_id(&odd, 0);
    let set = Record::new()
        .with(0, 33u64)
        .with(1, odd)
        .with(2, 1u64)
        .with(3, "x");
    assert!(check(&a, vec![set]).is_err());
    let del = Record::new().with(0, 35u64).with(1, odd);
    assert!(check(&a, vec![del]).is_err());
    // the node is in the state all the same, and does not fit
    let n = a.space.state().node(&odd).unwrap().clone();
    assert!(!family.fits(a.space.state(), &n));
    // a move with a key past its three is refused, as the others are
    let note = a.write(vec![create(
        Value::from(1u64),
        Value::from(ROOT),
        Record::new(),
    )]);
    let note = cardinal_space::entry::derived_id(&note, 0);
    let mv = Record::new()
        .with(0, 34u64)
        .with(1, note)
        .with(2, ROOT)
        .with(3, "moved");
    assert!(check(&a, vec![mv.clone()]).is_ok());
    let r = check(&a, vec![mv.with(4, "was")]).unwrap_err();
    assert!(r.why.contains("fields 1 to 3"), "{}", r.why);
}

/// D264: what a name means for an application's kind is its document's to
/// say, so a node of an application, named, is accepted for state, and
/// keeps its name, in a `create` and a `move`, whatever its kind's number
/// means in a core profile.
#[test]
fn an_application_node_with_a_name_is_accepted() {
    let root = root();
    let mut a = ana(&root);
    let e = a.write(vec![create(
        Value::from(1u64),
        Value::from(ROOT),
        Record::new().with(1, "hello"),
    )]);
    assert!(a.space.state().is_accepted(&e));
    let note = cardinal_space::entry::derived_id(&e, 0);
    assert_eq!(a.space.state().node(&note).unwrap().name, "n");
    let mv = Record::new()
        .with(0, 34u64)
        .with(1, note)
        .with(2, ROOT)
        .with(3, "moved");
    let e = a.write(vec![mv]);
    assert!(a.space.state().is_accepted(&e));
    assert_eq!(a.space.state().node(&note).unwrap().name, "moved");
}

/// D267 (`profiles.md#document-nodes`): a document node has the empty
/// name. The genesis writes it so; an entry that gives one another name,
/// signed by a writer that does not go through `Space::write`, is not
/// accepted for state.
#[test]
fn a_document_node_has_the_empty_name() {
    use cardinal_space::SpaceEntryBuilder;
    let root = root();
    let mut a = ana(&root);
    let doc = a
        .space
        .state()
        .nodes()
        .find(|n| n.kind == NodeKind::Uint(DOCUMENT_NODE))
        .unwrap();
    assert_eq!(doc.name, "", "the genesis writes the empty name");
    let mut named = application::document_node(&other());
    named = named.with(3, "Tags");
    let e = SpaceEntryBuilder::new(
        a.space.id(),
        &a.space.heads(),
        a.log.id(),
        a.space.head_of(&a.log, &a.dev.space),
        a.space.current_epoch().unwrap(),
    )
    .ops(vec![SpaceOp::from_record(named)])
    .in_suite(a.space.space_suite())
    .sign(&a.dev.space)
    .unwrap();
    let id = e.id();
    a.space.insert_entry(e);
    assert!(!a.space.state().is_accepted(&id));
    assert_eq!(a.doc_nodes(), 1);
}

/// Recipes as they are written since D369, with a file and a time in one.
fn recipes(shelf: Value) -> Document {
    let fields = vec![field(1, "name", 1), field(2, "photo", 8), shelf];
    let recipe = kind(1, "recipe", Value::from(0u64), false, fields);
    let step = kind(
        2,
        "step",
        Value::from(1u64),
        false,
        vec![field(1, "words", 1)],
    );
    document("Recipes", vec![recipe, step])
}

fn photo(n: u8) -> Record {
    use cardinal_space::files::BlobRef;
    BlobRef {
        id: [n; 32],
        key: [9; 32],
        size: 700,
        levels: 0,
    }
    .to_record()
}

/// A recipe with a photo, and a step under it, in a space of `doc`; and the
/// copy taken of it.
fn copied(doc: &Document, recipe: Record) -> (Ana, cardinal_space::copy::Content, usize) {
    let mut a = ana(doc);
    a.write(vec![
        create(Value::from(1u64), Value::from(ROOT), recipe),
        create(
            Value::from(2u64),
            Value::from(0u64),
            Record::new().with(1, "Bake"),
        ),
    ]);
    let (c, files) = cardinal_space::copy::Content::take(&a.space, doc, None).unwrap();
    (a, c, files.len())
}

/// A picture is put in without its name, and a copy of what has pictures is
/// what it was before files had names, byte for byte: the hash is of the copy
/// that trial.4 (21b0902d) makes, and takes.
#[test]
fn a_copy_with_a_photo_is_what_it_was() {
    let doc = recipes(field(3, "shelf", 1));
    let recipe = Record::new()
        .with(1, "Pie")
        .with(2, photo(1))
        .with(3, "Sweet");
    let (_, c, files) = copied(&doc, recipe);
    assert_eq!((c.len(), files), (2, 1));
    let head = c.head();
    let hash = blake3::hash(&head).to_hex();
    assert_eq!(&hash[..16], "ed26b94c2c9d296a");
}

/// `basics/copies.md`, key 4: what a file is called goes with a copy, and so
/// does a text that is none of a field's choices.
#[test]
fn a_copy_has_what_its_files_are_called() {
    use cardinal_space::copy::{Content, Making, Sent};
    let shelf = |choices: &[&str]| {
        let r = Record::new().with(1, 3u64).with(2, "shelf").with(3, 1u64);
        Value::Record(r.with(5, Value::list(choices.iter().map(|c| Value::from(*c)))))
    };
    let doc = recipes(shelf(&["Sweet", "Savoury"]));
    let card = application::Called::new(Some("Card.pdf".into()), Some("application/pdf".into()));
    let card = card.unwrap().beside(photo(1));
    let recipe = Record::new()
        .with(1, "Pie")
        .with(2, card.clone())
        .with(3, "Puddings");
    let (_, c, _) = copied(&doc, recipe);
    let sent = Sent {
        called: "Recipes".into(),
        holds: None,
        application: doc.name,
        thing: false,
        content: cardinal_space::files::BlobRef::from_record(&photo(2)).unwrap(),
        look: None,
    };
    let head = c.head();
    let c = Content::read(&head[4..], head.len() as u64 + 700, &sent).unwrap();
    let mut b = ana(&doc);
    let files = [cardinal_space::files::BlobRef::from_record(&photo(1)).unwrap()];
    let me = b.log.id();
    let mut making = Making::new(&c, &files, 1 << 20).unwrap();
    while let Some(ops) = making.next(b.space.state(), &me).unwrap() {
        let e = b.write(ops);
        making.wrote(&e);
    }
    let made = making.first().unwrap();
    let n = b.space.state().node(&made).unwrap();
    assert_eq!(n.field(2), Some(&Value::Record(card)));
    assert_eq!(n.field(3), Some(&Value::from("Puddings")));
}

/// A field with choices takes one of them from a program, or what it has.
#[test]
fn a_program_writes_one_of_the_choices() {
    let shelf = Record::new().with(1, 3u64).with(2, "shelf").with(3, 1u64);
    let shelf = shelf.with(5, Value::list(["to read", "read"].map(Value::from)));
    let doc = recipes(Value::Record(shelf));
    let family = Family::new(vec![doc.clone()]).unwrap();
    let mut a = ana(&doc);
    let me = a.log.id();
    let make = |shelf: &str| {
        let fields = Record::new().with(1, "Emma").with(3, shelf);
        create(Value::from(1u64), Value::from(ROOT), fields)
    };
    let check = |a: &Ana, op: Record| application::check(&family, a.space.state(), &me, &[op]);
    assert!(check(&a, make("read")).is_ok());
    let r = check(&a, make("Read")).unwrap_err();
    assert!(r.why.contains("choices"), "{}", r.why);
    // older software wrote another, which is there like any text
    let e = a.write(vec![make("lent")]);
    let id = cardinal_space::entry::derived_id(&e, 0);
    let n = a.space.state().node(&id).unwrap().clone();
    assert!(family.fits(a.space.state(), &n));
    let set = |to: Option<&str>| {
        let r = Record::new().with(0, 33u64).with(1, id).with(2, 3u64);
        r.with_opt(3, to)
    };
    assert!(check(&a, set(Some("lent"))).is_ok(), "what it has");
    assert!(check(&a, set(Some("to read"))).is_ok());
    assert!(check(&a, set(None)).is_ok(), "nothing");
    assert!(check(&a, set(Some("given"))).is_err());
}
