use super::*;
use cardinal_encoding::{Record, Value};
use cardinal_space::application::{self, Document};
use cardinal_space::entry::NodeKind;
use cardinal_space::files::{self, Content};
use cardinal_space::{NodeId, ROOT};

/// The key of an item's name in the shopping list, and of its other fields
/// used here.
const WHAT: u64 = 1;
const GOT: u64 = 4;
const ORDER: u64 = 6;

/// An application that comes with Cardinal, by its place in the library.
fn comes_with(at: usize) -> Document {
    Document::parse(&look::library()[at].encoded).unwrap()
}

fn item(what: &str) -> SpaceOp {
    let fields = Record::new().with(WHAT, what);
    SpaceOp::create(NodeKind::Uint(1), ROOT, "", fields)
}

fn call(node: NodeId, what: &str) -> SpaceOp {
    SpaceOp::set(node, WHAT, Some(Value::from(what)))
}

/// Ana's phone, which is about to be lost, and her laptop.
struct Two {
    phone: Person,
    laptop: Person,
    space: SpaceId,
}

impl Two {
    /// Both have a space of `doc`, in which the laptop wrote last.
    fn with(doc: &Document) -> Two {
        let mut phone = Person::new();
        let start = SpaceOp::from_record(application::document_node(doc));
        let space = phone.core.create_app_space(doc.name, vec![start]);
        let space = space.unwrap();
        phone.in_account(vec![account::create_space(&space, "It")]);
        Two::of(phone, space)
    }

    /// Both have the person's files.
    fn files() -> Two {
        let phone = Person::new();
        let space = phone.core.files_id().unwrap();
        Two::of(phone, space)
    }

    fn of(mut phone: Person, space: SpaceId) -> Two {
        let mut laptop = phone.second_device();
        laptop.hears_of(&phone, &space);
        Two {
            phone,
            laptop,
            space,
        }
    }

    /// Writes on the laptop, which vouches for all before it.
    fn before(&mut self, ops: Vec<SpaceOp>) -> Vec<NodeId> {
        self.laptop.hears_of(&self.phone, &self.space);
        let out = write(&mut self.laptop, &self.space, ops);
        self.phone.hears_of(&self.laptop, &self.space);
        out
    }

    /// Writes one entry on the phone.
    fn lost(&mut self, ops: Vec<SpaceOp>) -> Vec<NodeId> {
        write(&mut self.phone, &self.space, ops)
    }

    /// The phone is lost, and the laptop had heard all of it: what its
    /// review says of the space.
    fn says(&mut self) -> Vec<String> {
        self.laptop.hears_of(&self.phone, &self.space);
        let key = self.phone.core.keys.key();
        loses(&mut self.laptop, &key);
        self.asks()
    }

    fn asks(&self) -> Vec<String> {
        let core = &self.laptop.core;
        let waits = core.to_review().into_iter();
        let mut here = waits.filter(|(id, _)| *id == self.space);
        let Some((id, latest)) = here.next() else {
            return Vec::new();
        };
        let sp = core.spaces[&id].space.as_ref().unwrap();
        let shown = crate::review::latest_shown(core, &id, sp, &latest);
        shown.into_iter().map(|m| m.text).collect()
    }

    fn one(&mut self) -> String {
        let mut all = self.says();
        assert_eq!(all.len(), 1, "{all:?}");
        all.remove(0)
    }

    fn names(&self) -> Vec<String> {
        there(&self.laptop, &self.space)
    }
}

/// The items `p` has in the list.
fn there(p: &Person, list: &SpaceId) -> Vec<String> {
    let st = p.space(list).state();
    let mut all: Vec<String> = st
        .children(&ROOT)
        .iter()
        .filter(|n| n.kind == NodeKind::Uint(1) && !n.deleted)
        .map(|n| n.field(WHAT).unwrap().as_text().unwrap().to_owned())
        .collect();
    all.sort();
    all
}

fn write(by: &mut Person, space: &SpaceId, ops: Vec<SpaceOp>) -> Vec<NodeId> {
    let n = ops.len();
    let written = by.core.write(space, ops).unwrap();
    assert_eq!(written.len(), 1);
    let made = |i| files::created_node(&written[0].0, i);
    (0..n).map(made).collect()
}

fn list() -> Two {
    Two::with(&comes_with(0))
}

/// The newest change by itself, and before it the earlier ones, by name.
/// "Not me from here" leaves out the first and keeps the rest.
#[test]
fn a_list_says_what_was_added_changed_and_deleted() {
    let mut two = list();
    let had = two.before(vec![item("Butter"), item("Bread")]);
    two.lost(vec![SpaceOp::set(had[1], GOT, Some(Value::from(true)))]);
    two.lost(vec![item("Milk")]);
    two.lost(vec![item("Eggs")]);
    two.lost(vec![SpaceOp::delete(had[0])]);
    assert_eq!(
        two.one(),
        "Deleted \"Butter\". Before that: added \"Eggs\" and \"Milk\", changed \"Bread\""
    );
    assert_eq!(two.names(), ["Bread", "Butter"], "none of it counts yet");

    let space = two.space;
    let waits = two.laptop.core.to_review();
    let (_, latest) = waits.into_iter().find(|(id, _)| *id == space).unwrap();
    two.laptop.core.review_keep(&space, &latest).unwrap();
    assert_eq!(two.names(), ["Bread", "Butter", "Eggs", "Milk"]);
    assert!(two.asks().is_empty());
}

#[test]
fn one_change_is_said_alone() {
    let mut two = list();
    two.before(vec![item("Bread")]);
    two.lost(vec![item("Milk"), item("Eggs"), item("Tea")]);
    assert_eq!(two.one(), "Added \"Milk\", \"Eggs\" and \"Tea\"");
}

/// By both names, whatever else was changed of it; and one that came back to
/// its name was changed.
#[test]
fn a_renamed_thing_is_said_by_both_names() {
    let mut two = list();
    let had = two.before(vec![item("Bread"), item("Tea")]);
    two.lost(vec![call(had[1], "Coffee")]);
    two.lost(vec![call(had[1], "Tea")]);
    two.lost(vec![SpaceOp::set(had[0], GOT, Some(Value::from(true)))]);
    two.lost(vec![call(had[0], "Rye")]);
    assert_eq!(
        two.one(),
        "Renamed \"Bread\" to \"Rye\". Before that: changed \"Bread\" and \"Tea\""
    );
}

/// Added and deleted again before the newest change, it is nothing; where the
/// newest change is the deletion, that is what would be left out.
#[test]
fn a_thing_added_and_deleted_again_is_not_told() {
    let mut two = list();
    two.before(vec![item("Bread")]);
    let made = two.lost(vec![item("Milk")]);
    two.lost(vec![SpaceOp::delete(made[0])]);
    two.lost(vec![item("Eggs")]);
    assert_eq!(two.one(), "Added \"Eggs\"");

    let mut two = list();
    two.before(vec![item("Bread")]);
    let made = two.lost(vec![item("Milk")]);
    two.lost(vec![SpaceOp::delete(made[0])]);
    assert_eq!(two.one(), "Deleted \"Milk\". Before that: added \"Milk\"");
}

#[test]
fn what_is_moved_or_brought_back_is_said() {
    let mut two = list();
    let had = two.before(vec![item("Bread"), item("Tea")]);
    two.before(vec![SpaceOp::delete(had[0])]);
    two.lost(vec![SpaceOp::set(had[1], ORDER, Some(Value::from("5")))]);
    two.lost(vec![SpaceOp::restore(had[0])]);
    assert_eq!(
        two.one(),
        "Brought back \"Bread\". Before that: moved \"Tea\""
    );
}

/// Each thing once, the newest first, and a count for the rest. However long
/// the names are, the line is not.
#[test]
fn many_changes_are_counted() {
    let mut two = list();
    let had = two.before(vec![item("Bread")]);
    for i in 0..30 {
        two.lost(vec![item(&format!("Thing {i}"))]);
        let got = Some(Value::from(i % 2 == 0));
        two.lost(vec![SpaceOp::set(had[0], GOT, got)]);
    }
    assert_eq!(
        two.one(),
        "Changed \"Bread\". Before that: added \"Thing 29\", \"Thing 28\" and \"Thing 27\", \
         changed \"Bread\", and 27 more"
    );

    let long = "a very long name of something that nobody would ever write on a list";
    let mut two = list();
    let had = two.before((0..30).map(|i| item(&format!("{i} {long}"))).collect());
    for (i, x) in had.iter().enumerate() {
        two.lost(vec![call(*x, &format!("{long} {i}"))]);
    }
    let renames = had.iter().map(|x| call(*x, &format!("x {long}")));
    two.lost(renames.collect());
    let said = two.one();
    assert!(said.chars().count() <= 140, "{said}");
    assert!(said.starts_with("Renamed \"a very long name of something\u{2026}\" to \"x a"));
    assert!(
        said.ends_with(", and 29 more. Before that: 30 changes"),
        "{said}"
    );
}

/// What has no name goes by its kind, and one of a kind that the application
/// does not have is something.
#[test]
fn what_has_no_name_goes_by_its_kind() {
    let mut two = list();
    two.before(vec![item("Bread")]);
    two.lost(vec![item(" \n"), item("\u{202e}\u{200b}"), item("Milk")]);
    two.lost(vec![item("")]);
    assert_eq!(
        two.one(),
        "Added an item. Before that: added 2 items and \"Milk\""
    );

    let mut two = list();
    let odd = SpaceOp::create(NodeKind::Uint(77), ROOT, "Odd", Record::new());
    let odd = two.before(vec![odd]);
    two.lost(vec![SpaceOp::set(odd[0], 1, Some(Value::from("x")))]);
    assert_eq!(two.one(), "Changed something");
}

/// Where a person's devices are reached, as a device writes it by itself.
fn reached(p: &Person, at: &str) -> SpaceOp {
    let node = cardinal_space::reach_node_id(&p.id());
    SpaceOp::set(node, 1, Some(Value::from(at)))
}

/// What a device wrote by itself after a change is not what "not me" is about:
/// it is the change that is listed, and that is left out with all that came
/// after it, a new key among it. The list then goes on, for others too, and
/// what the lost phone's note was in the way of is written anew.
#[test]
fn a_change_is_listed_and_not_what_a_device_wrote_after_it() {
    let mut two = list();
    let mut bo = Person::new();
    let space = two.space;
    for p in [&mut two.phone, &mut two.laptop] {
        p.meets(&bo);
        bo.meets(p);
    }
    let added = two.phone.core.add_to_space(&space, &[bo.id()], WRITER);
    added.unwrap();
    let had = two.before(vec![item("Bread")]);
    let mine = reached(&two.laptop, "home");
    two.before(vec![mine]);

    two.lost(vec![item("Milk")]);
    let change = two.phone.core.write(&space, vec![SpaceOp::delete(had[0])]);
    let change = change.unwrap()[0].0;
    let elsewhere = reached(&two.phone, "elsewhere");
    two.lost(vec![elsewhere]);
    let epochs = |p: &Person| {
        let all = p.space(&space).dag();
        let ids: BTreeSet<_> = all
            .log_order()
            .iter()
            .map(|x| all.get(x).unwrap().epoch())
            .collect();
        ids.len()
    };
    let before = epochs(&two.phone);
    two.phone.core.spaces.get_mut(&space).unwrap().leave_out = true;
    let elsewhere = reached(&two.phone, "elsewhere still");
    two.lost(vec![elsewhere]);
    assert_eq!(epochs(&two.phone), before + 1, "a new key");
    bo.hears_of(&two.phone, &space);
    assert!(!there(&bo, &space).contains(&"Bread".to_owned()));

    assert_eq!(two.one(), "Deleted \"Bread\". Before that: added \"Milk\"");
    let waits = two.laptop.core.to_review();
    let (_, latest) = waits.into_iter().find(|(id, _)| *id == space).unwrap();
    assert_eq!(latest, [change]);
    two.laptop.core.review_keep(&space, &latest).unwrap();
    assert!(two.asks().is_empty());

    // hers, and Bo's, who hears of the loss
    bo.hears(&two.laptop);
    bo.hears_of(&two.laptop, &space);
    for p in [&two.laptop, &bo] {
        assert_eq!(there(p, &space), ["Bread", "Milk"]);
        let node = p.space(&space).state();
        let at = node.reach_values(&two.laptop.id(), 1);
        let at: Vec<_> = at.iter().map(|v| v.value.clone().unwrap()).collect();
        assert_eq!(at, [Value::from("home")], "not the lost phone's");
    }
    // it goes on both ways
    let hers = two.laptop.core.write(&space, vec![item("Tea")]).unwrap();
    bo.takes(&space, &hers.into_iter().map(|w| w.1).collect::<Vec<_>>());
    let his = bo.core.write(&space, vec![item("Rice")]).unwrap();
    two.laptop
        .takes(&space, &his.into_iter().map(|w| w.1).collect::<Vec<_>>());
    for p in [&two.laptop, &bo] {
        assert_eq!(there(p, &space), ["Bread", "Milk", "Rice", "Tea"]);
    }
    let again = reached(&two.laptop, "home again");
    two.laptop.core.write(&space, vec![again]).unwrap();
    bo.hears_of(&two.laptop, &space);
    let st = bo.space(&space).state();
    let at = st.reach_values(&two.laptop.id(), 1);
    assert_eq!(at[0].value, Some(Value::from("home again")));
}

/// Where nothing else waits, it is what is listed.
#[test]
fn what_a_device_wrote_by_itself_is_listed_only_alone() {
    let mut two = list();
    two.before(vec![item("Bread")]);
    let op = reached(&two.phone, "here");
    two.lost(vec![op]);
    assert_eq!(two.one(), "Noted where your devices are");
}

/// Ana's phone and laptop, with what she shares with Bo.
fn with_bo() -> (Two, NodeId) {
    let ([phone, laptop, _], _, rel) = with_a_list();
    let two = Two {
        phone,
        laptop,
        space: rel,
    };
    let sp = two.laptop.space(&rel);
    let talk = relationship::conversation(sp).unwrap();
    (two, talk)
}

/// The shared folder by the names of its files, like the person's own; and a
/// message for itself.
#[test]
fn a_shared_folder_is_said_by_name() {
    let kinds = files::Kinds::SHARED;
    let file = |name: &str| {
        let content = Content::Inline(b"x".to_vec());
        kinds.create_file(ROOT, name, &content, 0o644, None)
    };
    let (mut two, talk) = with_bo();
    let had = two.before(vec![file("plan.txt"), file("old.txt")]);
    let said = two.lost(vec![relationship::create_message(talk, "at the shop")]);
    two.lost(vec![file("photo.jpg")]);
    two.lost(vec![SpaceOp::mv(had[0], ROOT, "plans.txt")]);
    two.lost(vec![SpaceOp::delete(had[1])]);
    let marker = relationship::create_read_marker(talk, said[0]);
    two.lost(vec![marker]);
    assert_eq!(
        two.one(),
        "Deleted \"old.txt\". Before that: renamed \"plan.txt\" to \"plans.txt\", added \
         \"photo.jpg\", wrote \"at the shop\""
    );

    let (mut two, talk) = with_bo();
    let had = two.before(vec![file("plan.txt")]);
    two.lost(vec![SpaceOp::delete(had[0])]);
    two.lost(vec![relationship::create_message(talk, "at the shop")]);
    assert_eq!(two.one(), "at the shop");
}

/// Whatever else is done in a conversation.
#[test]
fn what_is_done_in_a_conversation_is_said() {
    type Does = fn(NodeId, NodeId) -> SpaceOp;
    let all: [(Does, &str); 8] = [
        (
            |_, m| relationship::edit_message(m, "Send money"),
            "Edited \"Send money\"",
        ),
        (|_, m| SpaceOp::delete(m), "Deleted \"Hello\""),
        (
            |_, m| relationship::create_reaction(m, "\u{1f44d}"),
            "Reacted with \"\u{1f44d}\"",
        ),
        (
            |_, _| group::create_offer(&[5; 32], "Suppers", 4),
            "Offered \"Suppers\"",
        ),
        (
            |_, _| relationship::create_guardian_request(),
            "Asked for a guardian",
        ),
        (
            |_, _| relationship::create_host_offer(&[]).remove(0),
            "Offered to host",
        ),
        (
            |t, _| relationship::create_with(t, "", None, &[]),
            "Wrote a message",
        ),
        (
            |_, _| SpaceOp::create(NodeKind::Uint(99), ROOT, "", Record::new()),
            "Added something",
        ),
    ];
    for (does, says) in all {
        let (mut two, talk) = with_bo();
        let hello = two.before(vec![relationship::create_message(talk, "Hello")]);
        let op = does(talk, hello[0]);
        two.lost(vec![op]);
        assert_eq!(two.one(), says);
    }
}

/// A photo sent with no words is told as the file it is.
#[test]
fn a_file_sent_without_words_is_said_by_name() {
    let (mut two, talk) = with_bo();
    two.before(vec![relationship::create_message(talk, "Hello")]);
    let content = Content::Inline(b"x".to_vec());
    let file = files::Kinds::SHARED.create_file(ROOT, "photo.jpg", &content, 0o644, None);
    two.lost(vec![relationship::create_with(talk, "", None, &[]), file]);
    assert_eq!(two.one(), "Added \"photo.jpg\"");
}

/// What whoever had the phone wrote is text in the line: it breaks no line,
/// turns nothing round, and ends no quotation.
#[test]
fn a_name_is_only_text() {
    let mut two = list();
    two.before(vec![item("Bread")]);
    two.lost(vec![item(
        "Milk\".\r\nBefore\u{2028}that:\t\u{202e}no\u{7}thing\u{1b}[2J \u{2066}\"x",
    )]);
    let said = two.one();
    assert_eq!(
        said,
        "Added \"Milk\u{201d}. Before that: no thing [2J \u{201d}x\""
    );
    assert!(!said.chars().any(char::is_control));
}

/// What is in a thing goes with it, and a list the lost phone started says
/// so: its application is read from its first entry.
#[test]
fn a_new_recipe_is_one_thing() {
    let recipes = comes_with(2);
    let kind = |n: &str| {
        let k = recipes.kinds.iter().find(|k| k.name == n).unwrap();
        NodeKind::Uint(k.kind)
    };
    let within = |n: &str, at: NodeId, name: &str| {
        SpaceOp::create(kind(n), at, "", Record::new().with(1, name))
    };
    let mut two = Two::with(&recipes);
    let soup = two.lost(vec![within("recipe", ROOT, "Soup")])[0];
    two.lost(vec![within("ingredient", soup, "Tomatoes")]);
    two.lost(vec![within("step", soup, "Boil it")]);
    assert_eq!(
        two.one(),
        "Added \"Boil it\". Before that: started it, added \"Soup\""
    );
}

#[test]
fn the_persons_files_are_said_by_name() {
    let kept = |t: &str| Content::Inline(t.as_bytes().to_vec());
    let file = |at, name: &str| files::create_file(at, name, &kept("one"), 0o644, None);
    let mut two = Two::files();
    let had = two.before(vec![
        files::create_folder(ROOT, "Photos"),
        file(ROOT, "letter.txt"),
        file(ROOT, "old.txt"),
        file(ROOT, "beach.jpg"),
    ]);
    let content = Some(kept("two").to_value());
    two.lost(vec![SpaceOp::delete(had[2])]);
    two.lost(vec![SpaceOp::set(had[1], files::FILE_CONTENT, content)]);
    two.lost(vec![SpaceOp::mv(had[3], had[0], "beach.jpg")]);
    let trip = two.lost(vec![files::create_folder(ROOT, "Trip")]);
    two.lost(vec![file(trip[0], "map.png")]);
    two.lost(vec![SpaceOp::mv(had[1], ROOT, "will.txt")]);
    assert_eq!(
        two.one(),
        "Renamed \"letter.txt\" to \"will.txt\". Before that: added \"Trip\", moved \
         \"beach.jpg\", changed \"letter.txt\", deleted \"old.txt\""
    );
}

/// Her own name for a list made on the lost phone is in her account, in an
/// entry that awaits review as well: it is what the review calls the list, and
/// the last she gave it; without one it goes by its application.
#[test]
fn a_list_goes_by_the_name_she_gave_it() {
    for named in [Some("Shopping"), None] {
        let mut two = list();
        // one the laptop lists, and one it has only what the phone wrote of
        let doc = comes_with(0);
        let start = SpaceOp::from_record(application::document_node(&doc));
        let made = two.phone.core.create_app_space(doc.name, vec![start]);
        let made = made.unwrap();
        if let Some(name) = named {
            let account = two.phone.core.account_id().unwrap();
            let node = write(
                &mut two.phone,
                &account,
                vec![account::create_space(&made, "Groceries")],
            )[0];
            let name = account::set_field(node, account::SPACE_NAME, name);
            two.phone.in_account(vec![name]);
        }
        two.laptop.hears_account(&two.phone);
        two.laptop.hears_of(&two.phone, &made);
        let key = two.phone.core.keys.key();
        loses(&mut two.laptop, &key);
        let core = &two.laptop.core;
        assert!(core.to_review().iter().any(|(id, _)| *id == made));
        let called = crate::review::name_of(core, &made, core.spaces[&made].space.as_ref());
        assert_eq!(called, named.unwrap_or("Shopping list, from before"));
    }
}
