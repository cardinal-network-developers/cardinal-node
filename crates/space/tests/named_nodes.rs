//! The fields that name a node of their space
//! (`profiles.md#shared-rules-normative`): a message's "in reply to" and a
//! read marker's message, in a relationship and in a group alike. The node
//! exists for the entry, or the entry is not accepted for state.

mod log;

use cardinal_encoding::{Record, Value};
use cardinal_space::entry::derived_id;
use cardinal_space::{reach_node_id, Profile, SpaceOp, ROOT};
use log::{create, id, Log, OWNER};

#[test]
fn a_reply_and_a_read_marker_name_a_node_that_is_there() {
    for profile in [Profile::RELATIONSHIP, cardinal_space::group::GROUP] {
        // kind, and the field that names a node
        for (kind, field) in [(2u64, 3u64), (4, 1)] {
            let mut l = Log::new(profile, 1);
            let genesis = l.space;
            let (e1, talk) = l.make(&[genesis], create(1, ROOT, "", Record::new()));
            let (e2, said) = l.make(&[e1], create(2, talk, "", Record::new().with(1, "a")));
            let (_, beside) = l.make(&[e1], create(2, talk, "", Record::new().with(1, "b")));
            let own = Record::new().with(15, 1u32);
            let with = |v: Option<Value>| create(kind, talk, "", own.clone().with_opt(field, v));
            let tried = [
                ("the message", Some(id(said)), true),
                ("left out", None, true),
                ("made beside it", Some(id(beside)), false),
                ("nothing", Some(id([5; 16])), false),
                ("the root", Some(id(ROOT)), false),
                ("a reach node", Some(id(reach_node_id(&OWNER))), false),
                ("a number", Some(Value::from(1u32)), false),
                ("no id's length", Some(Value::from(vec![1u8; 15])), false),
            ];
            for (what, value, taken) in tried {
                // as it is created, and as it is set
                let made = l.write(&[e2], vec![with(value.clone())]);
                let plain = l.write(&[e2], vec![with(None)]);
                let node = derived_id(&plain, 0);
                let set = l.write(&[plain], vec![SpaceOp::set(node, field, value)]);
                let st = l.state();
                assert_eq!(st.is_accepted(&made), taken, "{what}: made");
                assert_eq!(st.is_accepted(&set), taken, "{what}: set");
            }
        }
    }
}
