//! `vectors/state-accepted.json`: which entries are accepted for state,
//! told from the fields of their ops (`state.md#operations`,
//! `profiles.md#shared-rules-normative`), and two fields of a node record
//! no other file has.

mod log;

use cardinal_encoding::{Record, Value};
use cardinal_space::entry::derived_id;
use cardinal_space::group::GROUP;
use cardinal_space::{reach_node_id, Profile, SpaceOp, ROOT};
use log::vectors::{Named, Vectors};
use log::{create, id, Log, OWNER, WRITER};

/// The place of each entry in log order says nothing of which it is, so
/// each is named beside its id.
fn tried(l: &Log, v: &mut Vectors, name: &str, what: &str, nodes: &Named, all: &[Tried]) {
    let st = l.state();
    let case = v.case(name, what, l, nodes);
    let one = |(what, x): &Tried| {
        serde_json::json!({
            "what": what,
            "entry_id": hex::encode(x),
            "accepted": st.is_accepted(x),
        })
    };
    case["tried"] = all.iter().map(one).collect();
}

type Tried = (String, [u8; 32]);

#[test]
fn the_vectors_of_what_is_accepted() {
    let mut v = Vectors::new(
        "state-accepted.json",
        "Which entries are accepted for state, told from their fields (state.md#operations, \
            profiles.md#shared-rules-normative). `tried` names the entries a case is about, \
            each by its id and what it holds.",
    );
    for (profile, space) in [
        (Profile::RELATIONSHIP, "a relationship"),
        (GROUP, "a group"),
    ] {
        let mut l = Log::new(profile, 1);
        let start = [l.space];
        let (e1, talk) = l.make(&start, create(1, ROOT, "", Record::new()));
        let (e2, said) = l.make(&[e1], create(2, talk, "", Record::new().with(1, "a")));
        let (_, beside) = l.make(&[e1], create(2, talk, "", Record::new().with(1, "b")));
        let mut all = Vec::new();
        for (kind, field, which) in [(2u64, 3u64, "an answer to"), (4, 1, "a read marker at")] {
            let own = Record::new().with(15, 1u32);
            for (what, value) in [
                ("the message", id(said)),
                ("a message made beside it", id(beside)),
                ("a node nobody made", id([5; 16])),
                ("the root", id(ROOT)),
                ("a reach node", id(reach_node_id(&OWNER))),
                ("the integer 1", Value::from(1u32)),
                ("15 bytes", Value::from(vec![1u8; 15])),
            ] {
                let op = create(kind, talk, "", own.clone().with(field, value));
                let x = l.write(&[e2], vec![op]);
                all.push((format!("{which} {what}"), x));
            }
        }
        tried(
            &l,
            &mut v,
            &format!("a field that names a node, in {space}"),
            "Field 3 of a message and field 1 of a read marker name a node that exists for the \
                entry, or the entry is not accepted.",
            &vec![("conversation", talk), ("message", said)],
            &all,
        );
    }

    // a flag is true or left out, and an unknown field changes nothing
    let mut l = Log::new(Profile::FILES, 1);
    let start = [l.space];
    let (e1, a) = l.make(&start, create(2, ROOT, "a", Record::new()));
    let set = |more: Record| {
        let r = SpaceOp::set(a, 1, Some("x".into())).record().clone();
        vec![SpaceOp::from_record(
            more.iter().fold(r, |r, (k, v)| r.with(*k, v.clone())),
        )]
    };
    let gone = |n: u32| {
        let r = SpaceOp::delete(a).record().clone();
        vec![SpaceOp::from_record(r.with(2, n))]
    };
    let all: Vec<Tried> = [
        (
            "a `set` with field 4 as 1",
            set(Record::new().with(4, 1u32)),
        ),
        (
            "a `set` with field 4 as 0",
            set(Record::new().with(4, 0u32)),
        ),
        ("a `set` with a field 99", set(Record::new().with(99, "?"))),
        ("a `delete` with field 2 as 1", gone(1)),
        ("a `delete` with field 2 as 0", gone(0)),
    ]
    .into_iter()
    .map(|(what, ops)| (what.to_owned(), l.write(&[e1], ops)))
    .collect();
    tried(
        &l,
        &mut v,
        "a flag that is true or left out",
        "A 0 there is malformed, so the op is one nobody defined, and its entry is not \
            accepted. A field the table does not list changes nothing.",
        &vec![("a", a)],
        &all,
    );

    let bound = [
        (Profile::ACCOUNT, 13u64, 1u64, "the person's own name"),
        (Profile::ACCOUNT, 4, 2, "a device's name"),
        (Profile::ACCOUNT, 1, 12, "a contact's suggested name"),
        (Profile::ACCOUNT, 1, 14, "a contact's public name"),
        (Profile::ACCOUNT, 1, 2, "a petname, which is not limited"),
        (
            Profile::RELATIONSHIP,
            8,
            3,
            "the name of someone introduced",
        ),
        (Profile::RELATIONSHIP, 8, 8, "an introduction's second name"),
        (GROUP, 8, 3, "the name of someone introduced"),
        (GROUP, 8, 8, "an introduction's second name"),
        (GROUP, 11, 2, "a member's name"),
        (GROUP, 1, 1, "a group's title, which is not limited"),
    ];
    for profile in [Profile::ACCOUNT, Profile::RELATIONSHIP, GROUP] {
        let mut l = Log::new(profile, 1);
        let start = [l.space];
        let mut all = Vec::new();
        for (_, kind, field, name) in bound.iter().filter(|b| b.0 == profile) {
            for n in [256, 257] {
                let fields = Record::new().with(*field, "a".repeat(n));
                let x = l.write(&start, vec![create(*kind, ROOT, "", fields)]);
                all.push((format!("{name} (kind {kind}, field {field}), {n} bytes"), x));
            }
        }
        let Profile::Core(n) = profile else { panic!() };
        tried(
            &l,
            &mut v,
            &format!("names that travel, in profile {n}"),
            "A field that holds a name that travels holds 256 bytes at most.",
            &Vec::new(),
            &all,
        );
    }

    // field 13, taken down, and field 12, arrival, where it differs
    let mut l = Log::new(GROUP, 1);
    let start = [l.space];
    let (e1, talk) = l.make(&start, create(1, ROOT, "", Record::new()));
    let own = Record::new().with(1, "a").with(15, 1u32);
    let e2 = l.write_as(WRITER, &[e1], vec![create(2, talk, "", own)]);
    let said = derived_id(&e2, 0);
    let e3 = l.write(&[e2], vec![SpaceOp::delete(said)]);
    let back = l.write_as(WRITER, &[e3], vec![SpaceOp::restore(said)]);
    v.case(
        "a message the owner took down",
        "The owner deletes the writer's message, and the writer restores it, which brings back \
            nothing: its record has field 13, and it is not deleted.",
        &l,
        &vec![("message", said)],
    );
    l.write(&[back], vec![SpaceOp::restore(said)]);
    v.case(
        "a message the owner put back",
        "The same, and the owner restores it: no field 13.",
        &l,
        &vec![("message", said)],
    );
    let mut l = Log::new(Profile::FILES, 1);
    let start = [l.space];
    let (e1, f) = l.make(&start, create(1, ROOT, "f", Record::new()));
    let (e2, a) = l.make(&[e1], create(2, ROOT, "a", Record::new()));
    let (e3, b) = l.make(&[e2], create(2, f, "b", Record::new()));
    let e4 = l.write(&[e3], vec![SpaceOp::mv(a, f, "b")]);
    let e5 = l.write(&[e4], vec![SpaceOp::delete(f)]);
    l.write(&[e5], vec![SpaceOp::restore(f)]);
    v.case(
        "arrivals",
        "Folder f and file a are made in the root, then b in f; then a is moved into f, and f \
            deleted and restored. Created in the order f, a, b (field 10), they arrived in the \
            order b, a, f, which field 12 says.",
        &l,
        &vec![("f", f), ("a", a), ("b", b)],
    );
    v.check();
}
