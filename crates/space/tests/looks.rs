//! Whose look a space has for everyone (`basics/looks.md`, D372): its
//! owner's, whatever another member's software writes; and it goes on where
//! the space does, also when somebody else looks after it from then on.

use cardinal_crypto::{HybridKeyPair, RecoveryPhrase};
use cardinal_encoding::{Record, Value};
use cardinal_identity::{Created, DeviceKeys, EntryId, IdentityLog};
use cardinal_space::application::{self, Document};
use cardinal_space::entry::Succession;
use cardinal_space::files::created_node;
use cardinal_space::group::{OWNER, WRITER};
use cardinal_space::looks::{self, Look};
use cardinal_space::{EpochKey, NodeKind, Profile, Space, SpaceOp, State, ROOT};

struct Person {
    log: IdentityLog,
    enc: HybridKeyPair,
    device: DeviceKeys,
}

fn person(n: u8) -> Person {
    let device = DeviceKeys::generate();
    let phrase = RecoveryPhrase::from_entropy(&[n; 32]);
    let made = IdentityLog::create_with(phrase, &device, HybridKeyPair::generate());
    let Created {
        log, encryption, ..
    } = made.unwrap();
    Person {
        log,
        enc: encryption,
        device,
    }
}

/// An application of notes: one from before keeps its looks among them.
fn notes(from_before: bool) -> Document {
    let kind = |n: u64, name: &str| {
        let field = Record::new().with(1, 1u64).with(2, name).with(3, 1u64);
        let kind = Record::new()
            .with(1, n)
            .with(2, name)
            .with(3, Value::list([Value::from(0u64)]));
        Value::Record(kind.with(5, Value::list([Value::Record(field)])))
    };
    let mut kinds = vec![kind(1, "note")];
    kinds.extend(from_before.then(|| kind(2, "look")));
    let r = Record::new()
        .with(0, 14u64)
        .with(1, "Notes")
        .with(2, "For the tests")
        .with(4, Record::new().with(1, true).with(2, 1u64))
        .with(5, Value::List(kinds))
        .with(6, "Words.\n");
    Document::parse(&r.encode()).unwrap()
}

/// Ana's space, and Bo's copy of it, who may write in it.
struct Two {
    doc: Document,
    people: [Person; 2],
    spaces: [Space; 2],
}

impl Two {
    fn new(doc: Document) -> Two {
        Two::made(doc, OWNER)
    }

    /// The same where `ana`, who starts it, has another role in it.
    fn made(doc: Document, ana_is: u64) -> Two {
        let [ana, bo] = [person(1), person(2)];
        let ops = vec![
            SpaceOp::add_member(ana.log.id(), ana_is),
            SpaceOp::add_member(bo.log.id(), WRITER),
            SpaceOp::from_record(application::document_node(&doc)),
        ];
        let keys = [ana.enc.public_key(), bo.enc.public_key()];
        let profile = Profile::Named(doc.name);
        let made = Space::create_with(profile, &ana.log, &ana.device.space, &keys, ops, Some(1));
        let (mut a, g) = made.unwrap();
        let mut b = Space::open_genesis(&g, &[&bo.enc], None).unwrap();
        for sp in [&mut a, &mut b] {
            sp.set_identities([ana.log.state(), bo.log.state()]);
        }
        Two {
            doc,
            people: [ana, bo],
            spaces: [a, b],
        }
    }

    /// One of them writes, and the other has it.
    fn put(&mut self, who: usize, time: u64, op: SpaceOp) -> EntryId {
        let p = &self.people[who];
        let sp = &mut self.spaces[who];
        let (id, sealed) = sp
            .write_entry(&p.log, &p.device.space, vec![op], Some(time))
            .unwrap();
        let other = 1 - who;
        let keys = &self.people[other].enc;
        self.spaces[other].receive(sealed, &[keys]).unwrap();
        id
    }

    fn say(&self, words: &'static str) -> SpaceOp {
        let encoded = !looks::in_document(&self.doc);
        looks::create(&self.doc, look(encoded, words))
    }

    /// What both go by, in words.
    fn worn(&self) -> Option<String> {
        let [a, b] = self.spaces.each_ref().map(|sp| worn(sp, &self.doc));
        assert_eq!(a, b);
        a
    }

    /// The space after it, which `who` makes, with only them named.
    fn goes_on(&self, who: usize) -> Space {
        let p = &self.people[who];
        let old = &self.spaces[who];
        let st = old.state();
        let from = Succession {
            succeeds: Some(old.id()),
            initial_state: Some(Record::new().with(1, st.root_hash())),
            cut: old.heads(),
            ..Succession::default()
        };
        let mut ops = vec![
            SpaceOp::add_member(p.log.id(), OWNER),
            SpaceOp::add_member(self.people[1 - who].log.id(), WRITER),
        ];
        ops.extend(looks::again(old, &p.log.id()));
        let initial = State::from_canonical(old.profile(), &st.canonical()).unwrap();
        let made = Space::create_successor(
            old.profile(),
            &from,
            EpochKey::generate(),
            initial,
            &p.log,
            &p.device.space,
            &self.people.each_ref().map(|p| p.enc.public_key()),
            ops,
            Some(100),
        );
        let (mut s, _) = made.unwrap();
        s.set_identities(self.people.each_ref().map(|p| p.log.state()));
        s
    }
}

fn look(encoded: bool, words: &str) -> Look<'_> {
    match encoded {
        true => Look::Encoded(words.as_bytes()),
        false => Look::Written(words),
    }
}

fn worn(sp: &Space, doc: &Document) -> Option<String> {
    Some(match looks::look(sp, doc)? {
        Look::Encoded(b) => String::from_utf8(b.to_vec()).unwrap(),
        Look::Written(t) => t.to_owned(),
    })
}

fn both() -> [Two; 2] {
    [false, true].map(|before| Two::new(notes(before)))
}

#[test]
fn only_the_owners_look_counts() {
    for mut t in both() {
        assert_eq!(t.worn(), None);
        // a writer's, whose own software would not have sent it
        let op = t.say("bo's");
        t.put(1, 2, op);
        assert_eq!(t.worn(), None);
        let op = t.say("ana's");
        let e = t.put(0, 3, op);
        let op = t.say("bo's again");
        t.put(1, 4, op);
        assert_eq!(t.worn().unwrap(), "ana's");

        // over hers, and taken away, and hers back
        let (hers, before) = (created_node(&e, 0), looks::in_document(&t.doc));
        let over = SpaceOp::set(
            hers,
            1,
            Some(if before {
                "bo's".into()
            } else {
                Value::from(&b"bo's"[..])
            }),
        );
        let e = t.put(1, 5, over);
        match before {
            // a thing of an application anyone may change: it is no longer her word
            true => assert_eq!(t.worn(), None),
            false => {
                assert!(!t.spaces[0].state().is_accepted(&e));
                assert_eq!(t.worn().unwrap(), "ana's");
            }
        }
        let me = t.people[0].log.id();
        let op = looks::set(&t.spaces[0], &t.doc, &me, look(!before, "ana's own"));
        t.put(0, 6, op);
        assert_eq!(t.worn().unwrap(), "ana's own");
        // she changes the one she has, where it is hers and the newest
        let nodes = |t: &Two| t.spaces[0].state().children(&ROOT).len();
        let many = nodes(&t);
        let op = looks::set(&t.spaces[0], &t.doc, &me, look(!before, "ana's last"));
        t.put(0, 7, op);
        assert_eq!(t.worn().unwrap(), "ana's last");
        assert_eq!(nodes(&t), many);
        let op = looks::set(&t.spaces[0], &t.doc, &me, look(!before, "and one more"));
        t.put(0, 8, op);
        assert_eq!(t.worn().unwrap(), "and one more");
        assert_eq!(nodes(&t), many);
    }
}

#[test]
fn a_look_that_is_anyones_is_none() {
    let mut t = Two::new(notes(false));
    // hers, but made so that anybody may change it
    let fields = Record::new().with(1, Value::from(&b"open"[..]));
    let op = SpaceOp::create(NodeKind::Named(looks::kind()), ROOT, "", fields);
    t.put(0, 2, op);
    assert_eq!(t.worn(), None);
}

#[test]
fn it_goes_on_where_the_space_does() {
    for mut t in both() {
        for (who, op) in [(0, t.say("ana's")), (1, t.say("bo's"))] {
            t.put(who, 2 + who as u64, op);
        }
        // hers still; and handed on, it has what it had until Bo sets another
        let s = t.goes_on(0);
        assert_eq!(worn(&s, &t.doc).unwrap(), "ana's");
        assert!(looks::again(&t.spaces[0], &t.people[0].log.id()).is_empty());
        let mut s = t.goes_on(1);
        assert_eq!(looks::whose(&s), t.people[1].log.id());
        assert_eq!(worn(&s, &t.doc).unwrap(), "ana's");
        // she has no more say in it
        let [ana, bo] = &t.people;
        let op = t.say("ana's late");
        s.write_entry(&ana.log, &ana.device.space, vec![op], Some(101))
            .unwrap();
        assert_eq!(worn(&s, &t.doc).unwrap(), "ana's");
        let new = look(!looks::in_document(&t.doc), "bo's now");
        let op = looks::set(&s, &t.doc, &bo.log.id(), new);
        s.write_entry(&bo.log, &bo.device.space, vec![op], Some(102))
            .unwrap();
        assert_eq!(worn(&s, &t.doc).unwrap(), "bo's now");
    }
}

/// Nobody has taken it on: her last look goes on, and nobody else gives it one.
#[test]
fn the_look_of_an_owner_who_left_goes_on() {
    for mut t in both() {
        let op = t.say("ana's");
        t.put(0, 2, op);
        t.put(0, 3, SpaceOp::leave());
        assert!(t.spaces.iter().all(|s| s.has_left(&t.people[0].log.id())));
        let op = t.say("bo's");
        t.put(1, 4, op);
        assert_eq!(t.worn().unwrap(), "ana's");
        assert_eq!(looks::whose(&t.spaces[1]), t.people[0].log.id());
        // until he looks after it, in the space after this
        let s = t.goes_on(1);
        assert_eq!(looks::whose(&s), t.people[1].log.id());
        assert_eq!(worn(&s, &t.doc).unwrap(), "ana's");
    }
}

#[test]
fn where_no_owner_is_named_whoever_started_it_gives_the_look() {
    for doc in [false, true].map(notes) {
        let mut t = Two::made(doc, WRITER);
        assert_eq!(t.spaces[0].owner(), None);
        let op = t.say("bo's");
        t.put(1, 2, op);
        assert_eq!(t.worn(), None);
        let op = t.say("ana's");
        t.put(0, 3, op);
        assert_eq!(t.worn().unwrap(), "ana's");
    }
}

/// In an application from before, what somebody wrote over the owner's look
/// is not made hers by a succession, which forgets who set what.
#[test]
fn what_another_wrote_over_it_is_not_carried_as_the_owners() {
    let mut t = Two::new(notes(true));
    let op = t.say("ana's first");
    t.put(0, 2, op);
    let op = t.say("ana's");
    let e = t.put(0, 3, op);
    t.put(
        1,
        4,
        SpaceOp::set(created_node(&e, 0), 1, Some("bo's".into())),
    );
    assert_eq!(t.worn().unwrap(), "ana's first");
    let s = t.goes_on(0);
    assert_eq!(worn(&s, &t.doc).unwrap(), "ana's first");
}
