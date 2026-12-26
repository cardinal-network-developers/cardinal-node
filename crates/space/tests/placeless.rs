//! A placeless node is always under the root
//! (`state.md#deletion-yields-to-concurrent-work`): wherever a `create`
//! says to put one, and whatever a `move` of one says, so that no deleted
//! folder takes a conversation with it at a fresh start.

mod log;

use cardinal_encoding::{Record, Value};
use cardinal_space::entry::derived_id;
use cardinal_space::group::GROUP;
use cardinal_space::{Profile, SpaceOp, State, ROOT};
use log::vectors::Vectors;
use log::{create, Log, WRITER};

#[test]
fn no_folder_takes_a_conversation_with_it() {
    for profile in [Profile::RELATIONSHIP, GROUP] {
        let mut l = Log::new(profile, 1);
        let start = [l.space];
        let (e1, talk) = l.make(&start, create(1, ROOT, "", Record::new()));
        let (e2, said) = l.make(&[e1], create(2, talk, "", Record::new().with(1, "a")));
        let (e3, folder) = l.make(&[e2], create(5, ROOT, "f", Record::new()));
        // moved into a folder, and one made there; what is under them is
        // where it was
        let put = vec![
            SpaceOp::mv(talk, folder, ""),
            create(1, folder, "", Record::new()),
            SpaceOp::mv(said, talk, ""),
        ];
        let e4 = l.write_as(WRITER, &[e3], put);
        let other = derived_id(&e4, 1);
        // the folder may go under the conversation, which is not beneath it
        let e5 = l.write_as(WRITER, &[e4], vec![SpaceOp::mv(folder, other, "f")]);
        let st = l.state();
        assert!(st.is_accepted(&e4));
        assert_eq!(st.node(&talk).unwrap().parent, ROOT);
        assert_eq!(st.node(&talk).unwrap().position_writer, e1);
        assert_eq!(st.node(&other).unwrap().parent, ROOT);
        assert_eq!(st.node(&said).unwrap().parent, talk);
        assert_eq!(st.node(&folder).unwrap().parent, other);

        // the folder deleted, a message beside it: nothing yields
        l.write_as(WRITER, &[e5], vec![SpaceOp::delete(folder)]);
        l.write(&[e5], vec![create(2, talk, "", Record::new())]);
        let st = l.state();
        assert!(st.node(&folder).unwrap().deleted && st.conflicts().is_empty());
        let fresh = st.without_deleted().unwrap();
        assert!(fresh.node(&folder).is_none());
        assert!(fresh.is_visible(&talk) && fresh.is_visible(&said));

        // a parent that is not there is still one that is not there
        let nowhere = l.write(&[e5], vec![create(1, [5; 16], "", Record::new())]);
        assert!(!l.state().is_accepted(&nowhere));

        // a canonical state that has one anywhere else is refused
        let mut nodes = st.canonical().list(1).unwrap().to_vec();
        for n in &mut nodes {
            let r = n.as_record().unwrap().clone();
            if r.bytes(1).unwrap() == talk {
                *n = Value::from(r.with(3, folder));
            }
        }
        let moved = st.canonical().with(1, Value::List(nodes));
        assert!(State::from_canonical(profile, &st.canonical()).is_ok());
        assert!(State::from_canonical(profile, &moved).is_err());
    }
}

/// `vectors/state-placeless.json`.
#[test]
fn the_vectors_of_a_placeless_node() {
    let mut v = Vectors::new(
        "state-placeless.json",
        "A placeless node is always under the root (state.md#deletion-yields-to-concurrent-work, \
            D356), in a relationship and in a group.",
    );
    for (profile, space) in [
        (Profile::RELATIONSHIP, "a relationship"),
        (GROUP, "a group"),
    ] {
        let mut l = Log::new(profile, 1);
        let start = [l.space];
        let (e1, talk) = l.make(&start, create(1, ROOT, "", Record::new()));
        let (e2, said) = l.make(&[e1], create(2, talk, "", Record::new().with(1, "a")));
        let (e3, folder) = l.make(&[e2], create(5, ROOT, "f", Record::new()));
        let put = vec![
            SpaceOp::mv(talk, folder, ""),
            create(1, folder, "", Record::new()),
        ];
        let e4 = l.write_as(WRITER, &[e3], put);
        l.write_as(WRITER, &[e4], vec![SpaceOp::delete(folder)]);
        let named = vec![
            ("conversation", talk),
            ("message", said),
            ("folder", folder),
            ("another conversation", derived_id(&e4, 1)),
        ];
        let st = l.state();
        let fresh = st.without_deleted().unwrap();
        let case = v.case(
            &format!("a conversation put in a folder, in {space}"),
            "A conversation with a message is moved into a folder, and another made in it, and \
                the folder is deleted. Both conversations are under the root, and neither is \
                deleted. `fresh_start_canonical` is what a successor marked a fresh start \
                begins with: everything but the folder.",
            &l,
            &named,
        );
        case["fresh_start_canonical"] = hex::encode(fresh.canonical().encode()).into();
        if profile == GROUP {
            let mut nodes = st.canonical().list(1).unwrap().to_vec();
            for n in &mut nodes {
                let r = n.as_record().unwrap().clone();
                if r.bytes(1).unwrap() == talk {
                    *n = Value::from(r.with(3, folder));
                }
            }
            let moved = st.canonical().with(1, Value::List(nodes));
            assert!(State::from_canonical(profile, &moved).is_err());
            v.more(
                "refused",
                serde_json::json!([{
                    "name": "a canonical state with a placeless node in a folder",
                    "what": "that of the group's case, but for the parent of the first \
                        conversation: not a state's canonical state, and refused",
                    "profile": 4,
                    "hex": hex::encode(moved.encode()),
                    "valid": false,
                }]),
            );
        }
    }
    v.check();
}
