//! Whose a node is, is settled when it is made
//! (`profiles.md#shared-rules-normative`): a `set` of field 15 violates the
//! profile, whoever writes it, so what a successor carries says what the
//! `create` said.

mod log;

use cardinal_encoding::Record;
use cardinal_space::entry::derived_id;
use cardinal_space::group::GROUP;
use cardinal_space::{reach_node_id, SpaceOp, ROOT};
use log::vectors::Vectors;
use log::{create, Log, ADMIN, OWNER, WRITER};

#[test]
fn nobody_changes_whose_a_node_is() {
    let mut l = Log::new(GROUP, 1);
    let start = [l.space];
    let own = create(2, ROOT, "", Record::new().with(1, "mine").with(15, 1u32));
    let free = create(5, ROOT, "ours", Record::new());
    let made = l.write_as(WRITER, &start, vec![own, free]);
    let [mine, ours] = [0, 1].map(|i| derived_id(&made, i));
    let set = |node, value: Option<u32>| {
        vec![
            SpaceOp::set(node, 15, value.map(Into::into)),
            SpaceOp::set(node, 1, Some("changed".into())),
        ]
    };
    let mut tried = Vec::new();
    for value in [Some(0), Some(1), None] {
        tried.push(l.write_as(WRITER, &[made], set(mine, value)));
        for who in [WRITER, ADMIN, OWNER] {
            tried.push(l.write_as(who, &[made], set(ours, value)));
        }
    }
    // a reach node's fields are its identity's own
    let reach = l.write_as(WRITER, &[made], set(reach_node_id(&WRITER), Some(1)));
    let st = l.state();
    assert!(tried.iter().all(|e| !st.is_accepted(e)), "whole entries");
    assert!(st.is_accepted(&reach));
    assert_eq!(st.owner_of(&mine), Some(WRITER));
    assert_eq!(st.owner_of(&ours), None);

    // and so in the space that follows
    let mut l = Log::succeeding(GROUP, 2, &st);
    let start = [l.space];
    let on = |node| vec![SpaceOp::set(node, 1, Some("now".into()))];
    let taken = l.write_as(WRITER, &start, on(mine));
    let not = l.write_as(ADMIN, &start, on(mine));
    let anyones = l.write_as(ADMIN, &start, on(ours));
    let st = l.state();
    assert!(st.is_accepted(&taken) && st.is_accepted(&anyones));
    assert!(!st.is_accepted(&not));
    assert_eq!(
        (st.owner_of(&mine), st.owner_of(&ours)),
        (Some(WRITER), None)
    );
}

/// `vectors/state-whose.json`.
#[test]
fn the_vectors_of_whose_a_node_is() {
    let mut v = Vectors::new(
        "state-whose.json",
        "Whose a node is, is settled when it is made (profiles.md#shared-rules-normative, D357): \
            an entry with a `set` of field 15 is not accepted for state, whoever writes it.",
    );
    let mut l = Log::new(GROUP, 1);
    let start = [l.space];
    let own = create(2, ROOT, "", Record::new().with(1, "mine").with(15, 1u32));
    let free = create(5, ROOT, "ours", Record::new());
    let made = l.write_as(WRITER, &start, vec![own, free]);
    let [mine, ours] = [0, 1].map(|i| derived_id(&made, i));
    let named = vec![("the writer's own", mine), ("anyone's", ours)];
    for (who, node, value) in [
        (WRITER, mine, None),
        (WRITER, ours, Some(1u32)),
        (OWNER, ours, Some(1)),
        (OWNER, ours, Some(0)),
    ] {
        l.write_as(
            who,
            &[made],
            vec![SpaceOp::set(node, 15, value.map(Into::into))],
        );
    }
    v.case(
        "a set of field 15",
        "The writer makes a node of their own and one that is anyone's. Then the writer clears \
            the first one's field 15 and sets the second's to 1, and the owner sets the \
            second's to 1 and to 0, all beside each other: none is accepted.",
        &l,
        &named,
    );
    let mut next = Log::succeeding(GROUP, 1, &l.state());
    let start = [next.space];
    let on = |node| vec![SpaceOp::set(node, 1, Some("now".into()))];
    let e = next.write_as(ADMIN, &start, on(mine));
    let e = next.write_as(ADMIN, &[e], on(ours));
    next.write_as(WRITER, &[e], on(mine));
    v.case(
        "after a succession",
        "A space that starts from that state: the admin's `set` on the writer's node is not \
            accepted, and the admin's on the other and the writer's on their own are.",
        &next,
        &named,
    );
    v.check();
}
