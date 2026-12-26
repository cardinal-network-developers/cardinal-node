//! Deletes beside each other
//! (`state.md#deletion-yields-to-concurrent-work`): a delete touches
//! nothing, so none makes another yield, and those of one node are one.
//! Every history is written with many salts, so that concurrent entries
//! fall in every order, and comes out the same.

mod log;

use cardinal_encoding::{Record, Value};
use cardinal_space::entry::derived_id;
use cardinal_space::{NodeId, NodeKind, Profile, SpaceOp, ROOT};
use log::vectors::Vectors;
use log::{create, id, Log};

const THERE: (bool, bool) = (false, false);
const GONE: (bool, bool) = (true, false);
const KEPT: (bool, bool) = (false, true);

/// Folder `f` with folder `g` with file `a`, and file `b` in `f`.
struct Tree {
    l: Log,
    last: [u8; 32],
    nodes: [NodeId; 4],
}

fn tree(salt: u64) -> Tree {
    let mut l = Log::new(Profile::FILES, salt);
    let start = [l.space];
    let under =
        |kind: u64, at, name| SpaceOp::create_under(NodeKind::Uint(kind), at, name, Record::new());
    let ops = vec![
        create(1, ROOT, "f", Record::new()),
        under(1, 0, "g"),
        under(2, 1, "a"),
        under(2, 0, "b"),
    ];
    let last = l.write(&start, ops);
    let nodes = [0, 1, 2, 3].map(|i| derived_id(&last, i));
    Tree { l, last, nodes }
}

/// The history's flags of f, g, a and b, and then those once each of them
/// was restored by someone who has seen everything, here and in a
/// successor: whatever the ids.
fn after(history: impl Fn(&mut Tree), want: [(bool, bool); 4], restored: [[(bool, bool); 4]; 4]) {
    for salt in 1..=12 {
        let mut t = tree(salt);
        history(&mut t);
        assert_eq!(t.l.flags(&t.nodes), want, "salt {salt}");
        let st = t.l.state();
        for (n, want) in t.nodes.iter().zip(restored) {
            let mut here = t.l.again();
            let heads = here.dag.heads();
            here.write(&heads, vec![SpaceOp::restore(*n)]);
            assert_eq!(here.flags(&t.nodes), want, "salt {salt}");
            let mut next = Log::succeeding(Profile::FILES, salt, &st);
            let start = [next.space];
            next.write(&start, vec![SpaceOp::restore(*n)]);
            assert_eq!(next.flags(&t.nodes), want, "salt {salt}, in a successor");
        }
    }
}

#[test]
fn two_deletes_of_one_node_are_one() {
    // two people delete one folder: it is gone, and one restore of it
    // brings back what either took
    let both = |t: &mut Tree| {
        let [f, ..] = t.nodes;
        t.l.write(&[t.last], vec![SpaceOp::delete(f)]);
        t.l.write(&[t.last], vec![SpaceOp::delete(f)]);
    };
    let there = [THERE; 4];
    after(
        both,
        [GONE; 4],
        [
            there,
            [GONE, THERE, THERE, GONE],
            [GONE, GONE, THERE, GONE],
            [GONE, GONE, GONE, THERE],
        ],
    );
}

#[test]
fn a_delete_of_a_folder_and_one_of_what_is_in_it_both_stand() {
    // f is deleted, and beside it g, on its own: all is gone, and g stays
    // deleted when f comes back, as one deleted before it would
    let both = |t: &mut Tree| {
        let [f, g, ..] = t.nodes;
        t.l.write(&[t.last], vec![SpaceOp::delete(f)]);
        t.l.write(&[t.last], vec![SpaceOp::delete(g)]);
    };
    after(
        both,
        [GONE; 4],
        [
            [THERE, GONE, GONE, THERE],
            [GONE, THERE, THERE, GONE],
            [GONE, GONE, THERE, GONE],
            [GONE, GONE, GONE, THERE],
        ],
    );
}

#[test]
fn work_beside_two_deletes_still_keeps_what_it_touches() {
    let three = |t: &mut Tree| {
        let [f, _, a, _] = t.nodes;
        t.l.write(&[t.last], vec![SpaceOp::delete(f)]);
        t.l.write(&[t.last], vec![SpaceOp::delete(f)]);
        t.l.write(&[t.last], vec![SpaceOp::set(a, 1, Some(Value::from(1u32)))]);
    };
    // f is kept, for what is in it, and b went with both deletes
    let kept = [KEPT, THERE, THERE, GONE];
    after(
        three,
        kept,
        [[THERE; 4], kept, kept, [KEPT, THERE, THERE, THERE]],
    );
    // a delete beside a delete written beside: gone, and no conflict
    let beside = |t: &mut Tree| {
        let [_, _, a, _] = t.nodes;
        t.l.write(&[t.last], vec![SpaceOp::delete(a)]);
        t.l.write(&[t.last], vec![SpaceOp::delete_beside(a)]);
    };
    let gone = [THERE, THERE, GONE, THERE];
    after(beside, gone, [gone, gone, [THERE; 4], gone]);
}

/// Beside each other g is moved out of f, f is deleted, and a in g is
/// deleted: the three entries.
fn moved_out(salt: u64) -> (Tree, [[u8; 32]; 3]) {
    let mut t = tree(salt);
    let [f, g, a, _] = t.nodes;
    let mut write = |op| t.l.write(&[t.last], vec![op]);
    let out = write(SpaceOp::mv(g, ROOT, "g"));
    let two = [f, a].map(|n| write(SpaceOp::delete(n)));
    (t, [out, two[0], two[1]])
}

/// A file deleted by itself stays deleted when the folder it was in is
/// restored, wherever it was moved meanwhile.
#[test]
fn a_flag_is_of_the_delete_that_names_the_nearest_node() {
    for salt in 1..=40 {
        let (t, _) = moved_out(salt);
        let [f, _, a, b] = t.nodes;
        assert_eq!(t.l.flags(&t.nodes), [KEPT, THERE, GONE, GONE]);
        let number = |n: NodeId| {
            let text = t.l.state().canonical();
            let nodes = text.get(1).and_then(|l| l.as_list()).unwrap().to_vec();
            let mut nodes = nodes.iter().filter_map(|n| n.as_record());
            let is = |r: &&Record| r.get(1).and_then(|v| v.as_bytes()) == Some(&n[..]);
            let node = nodes.find(is).expect("a node");
            node.get(6).and_then(|v| v.as_uint()).unwrap()
        };
        assert_eq!(number(f), number(b), "salt {salt}");
        assert_ne!(number(a), number(b), "salt {salt}");
        // and so a restore of a alone brings it back, and one of f not
        for (n, want) in [
            (f, [THERE, THERE, GONE, THERE]),
            (a, [KEPT, THERE, THERE, GONE]),
        ] {
            let mut l = t.l.again();
            let heads = l.dag.heads();
            l.write(&heads, vec![SpaceOp::restore(n)]);
            assert_eq!(l.flags(&t.nodes), want, "salt {salt}");
        }
    }
}

/// g is moved out of f into a folder q; beside that f is deleted; and q is
/// deleted by one who saw the move. The two deletes, and q.
fn moved_across(salt: u64) -> (Tree, [[u8; 32]; 2], NodeId) {
    let mut t = tree(salt);
    let [f, g, ..] = t.nodes;
    let (made, q) = t.l.make(&[t.last], create(1, ROOT, "q", Record::new()));
    let moved = t.l.write(&[made], vec![SpaceOp::mv(g, q, "g")]);
    let two = [(made, f), (moved, q)];
    let two = two.map(|(on, n)| t.l.write(&[on], vec![SpaceOp::delete(n)]));
    (t, two, q)
}

/// Which delete names the nearest node is told from where the nodes are
/// now, not from where each delete found them. a was taken by both deletes,
/// two below the node of each; now it is in q.
#[test]
fn the_nearest_is_told_from_where_the_nodes_are() {
    for salt in 1..=12 {
        let (t, two, q) = moved_across(salt);
        let [f, g, a, b] = t.nodes;
        let nodes = [f, g, a, b, q];
        assert_eq!(t.l.flags(&nodes), [KEPT, GONE, GONE, GONE, GONE]);
        let after = |ops: &[SpaceOp]| {
            let mut l = t.l.again();
            let mut last = two.to_vec();
            for op in ops {
                last = vec![l.write(&last, vec![op.clone()])];
            }
            l.flags(&nodes)
        };
        let back = SpaceOp::mv(g, f, "g");
        let [of_f, of_q] = [f, q].map(SpaceOp::restore);
        // everybody sees a in g in q, so q brings it back
        let got = after(std::slice::from_ref(&of_q));
        assert_eq!(got, [KEPT, THERE, THERE, GONE, THERE], "salt {salt}");
        // and f does not, unless g was moved back into it before: then a is
        // f's again, though not g, which only the delete of q took
        let got = after(std::slice::from_ref(&of_f));
        assert_eq!(got, [THERE, GONE, GONE, THERE, GONE], "salt {salt}");
        let got = after(&[back.clone(), of_f]);
        assert_eq!(got, [THERE, GONE, THERE, THERE, GONE], "salt {salt}");
        let got = after(&[back.clone(), of_q.clone()]);
        assert_eq!(got, [KEPT, GONE, GONE, GONE, THERE], "salt {salt}");
        let got = after(&[of_q, back]);
        assert_eq!(got, [KEPT, THERE, THERE, GONE, THERE], "salt {salt}");
    }
}

/// How a third delete of f is written, beside two that are one after the
/// other.
#[derive(Clone, Copy)]
enum Third {
    Plain,
    Beside,
    Nothing,
}

/// f is deleted, b moved out, f restored, b moved back, f deleted again;
/// and a third delete of f beside all of it.
fn twice(salt: u64, third: Third) -> Tree {
    let mut t = tree(salt);
    let [f, .., b] = t.nodes;
    let mut last = t.last;
    let mut beside = t.last;
    let mut then = |op| {
        last = t.l.write(&[last], vec![op]);
        last
    };
    if matches!(third, Third::Nothing) {
        beside = then(SpaceOp::delete(f));
        then(SpaceOp::restore(f));
    }
    then(SpaceOp::delete(f));
    then(SpaceOp::mv(b, ROOT, "b"));
    then(SpaceOp::restore(f));
    then(SpaceOp::mv(b, f, "b"));
    then(SpaceOp::delete(f));
    let op = match third {
        Third::Beside => SpaceOp::delete_beside(f),
        _ => SpaceOp::delete(f),
    };
    t.l.write(&[beside], vec![op]);
    t
}

/// Two deletes are one where a third is beside both, and that third is a
/// delete that does something.
#[test]
fn a_third_delete_makes_two_one() {
    for salt in 1..=12 {
        for (third, one) in [
            (Third::Plain, true),
            (Third::Beside, false),
            (Third::Nothing, false),
        ] {
            let t = twice(salt, third);
            assert_eq!(t.l.flags(&t.nodes), [GONE; 4]);
            let [f, ..] = t.nodes;
            let mut l = t.l.again();
            let heads = l.dag.heads();
            l.write(&heads, vec![SpaceOp::restore(f)]);
            let b = if one { THERE } else { GONE };
            assert_eq!(l.flags(&t.nodes), [THERE, THERE, THERE, b], "salt {salt}");
        }
    }
}

/// The message an answer or a read marker names is deleted all the same:
/// field 3 of the one and field 1 of the other touch nothing.
#[test]
fn a_reply_and_a_read_marker_do_not_touch_the_message() {
    for salt in 1..=12 {
        let mut l = Log::new(Profile::RELATIONSHIP, salt);
        let start = [l.space];
        let (e1, talk) = l.make(&start, create(1, ROOT, "", Record::new()));
        let (e2, said) = l.make(&[e1], create(2, talk, "", Record::new()));
        let named = |kind, field| create(kind, talk, "", Record::new().with(field, id(said)));
        let reply = l.write(&[e2], vec![named(2, 3)]);
        let marker = l.write(&[e2], vec![named(4, 1)]);
        let gone = l.write(&[e2], vec![SpaceOp::delete(said)]);
        assert_eq!(l.flags(&[said, talk]), [GONE, THERE]);
        let st = l.state();
        assert!([reply, marker, gone].iter().all(|e| st.is_accepted(e)));
        // a reaction under it is something else
        l.write(&[e2], vec![create(3, said, "", Record::new())]);
        assert_eq!(l.flags(&[said, talk]), [KEPT, THERE]);
    }
}

/// `vectors/state-two-deletes.json`.
#[test]
fn the_vectors_of_deletes_beside_each_other() {
    let mut v = Vectors::new(
        "state-two-deletes.json",
        "Deletes beside each other, and what does not touch a node \
            (state.md#deletion-yields-to-concurrent-work, D358). Folder f holds folder g and \
            file b, and g holds file a.",
    );
    let named = |t: &Tree| {
        let [f, g, a, b] = t.nodes;
        vec![("f", f), ("g", g), ("a", a), ("b", b)]
    };
    let two = |salt, x: usize, y: usize| {
        let mut t = tree(salt);
        let (x, y) = (t.nodes[x], t.nodes[y]);
        let both = [x, y].map(|n| t.l.write(&[t.last], vec![SpaceOp::delete(n)]));
        // two alike would be one entry
        assert_ne!(both[0], both[1]);
        let named = named(&t);
        (t.l, named, both)
    };
    let whole = "Neither delete makes the other yield: f and all in it is deleted, with no \
        conflict and one delete number.";
    v.both("two deletes of one folder", whole, |salt| two(salt, 0, 0));
    let nearer = "f is deleted and, beside that, g. Both stand. g and a have the number of the \
        delete that names g, and f and b that of the other.";
    v.both(
        "a delete of a folder and one of what is in it",
        nearer,
        |salt| two(salt, 0, 1),
    );
    let restored = |salt, y: usize| {
        let (l, named, both) = two(salt, 0, y);
        let mut next = l.again();
        next.write(&both, vec![SpaceOp::restore(named[0].1)]);
        (next, named, both)
    };
    v.both(
        "one restore after two deletes of one folder",
        "f, deleted by two beside each other, is restored once: all is back.",
        |salt| restored(salt, 0),
    );
    v.both(
        "a restore of the folder after both",
        "f, deleted beside a delete of g, is restored: f and b are back, and g and a stay \
            deleted.",
        |salt| restored(salt, 1),
    );
    // the order in which the one merge had taken g out of f before a's own
    // delete came to it, and the other way round
    for (n, moved_first) in [(1, true), (2, false)] {
        let (t, both) = (1..)
            .map(moved_out)
            .find(|(t, [out, f, a])| {
                let at = |x| t.l.dag.position(x);
                let want = match moved_first {
                    true => [out, f, a],
                    false => [a, f, out],
                };
                want.is_sorted_by_key(|x| at(x))
            })
            .unwrap();
        let restored = {
            let mut l = t.l.again();
            l.write(&both, vec![SpaceOp::restore(t.nodes[0])]);
            l
        };
        v.case(
            &format!("a file deleted beside its folder, and a folder moved out ({n})"),
            "Beside each other, f is deleted, a is deleted, and g, which holds a, is moved out \
                of f. g and f stay. a is deleted, with the number of the delete that names it, \
                whichever comes first, and b with that of the other.",
            &t.l,
            &named(&t),
        );
        v.case(
            &format!("the same, and the folder is restored ({n})"),
            "f is restored by one who has seen all three: b is back, and a stays deleted.",
            &restored,
            &named(&t),
        );
    }
    // where the nodes are now says which is nearest
    type Then = fn(&[NodeId; 5]) -> Vec<SpaceOp>;
    let across =
        "g, which holds a, is moved from f into q. Beside that f is deleted, and q by one \
        who saw the move. The first delete yields at g, and takes a and b; the second takes q, g \
        and a.";
    let then: [(&str, &str, Then); 5] = [
        (
            "a file two deletes took, its folder moved from the one to the other",
            "a is in q now, so it has the number of the delete of q, whichever comes first.",
            |_| vec![],
        ),
        (
            "the same, and the folder it is in now is restored",
            "Then q is restored: g and a are back, and b stays deleted.",
            |[.., q]| vec![SpaceOp::restore(*q)],
        ),
        (
            "the same, and its folder is moved back",
            "Then g is moved back into f. The number is told after every entry: a has that of \
                the delete of f now, as b has, and g that of the delete of q, the only one that \
                took it.",
            |[f, g, ..]| vec![SpaceOp::mv(*g, *f, "g")],
        ),
        (
            "the same, moved back, and then the first folder is restored",
            "Then g is moved back into f, and after that f is restored. A restore goes by where \
                the nodes are at its own place in log order: a and b are back, and g, with a in \
                it, stays deleted.",
            |[f, g, ..]| vec![SpaceOp::mv(*g, *f, "g"), SpaceOp::restore(*f)],
        ),
        (
            "the same, the second folder is restored, and then its folder is moved back",
            "Then q is restored, and after that g is moved back into f. The restore came before \
                the move: g and a are back.",
            |[f, g, _, _, q]| vec![SpaceOp::restore(*q), SpaceOp::mv(*g, *f, "g")],
        ),
    ];
    for (name, more, then) in then {
        v.both(name, &format!("{across} {more}"), |salt| {
            let (mut t, two, q) = moved_across(salt);
            let [f, g, a, b] = t.nodes;
            let mut last = two.to_vec();
            for op in then(&[f, g, a, b, q]) {
                last = vec![t.l.write(&last, vec![op])];
            }
            let named = [named(&t), vec![("q", q)]].concat();
            (t.l, named, two)
        });
    }
    let what =
        "f is deleted, and restored after b was moved out of it, so b stays deleted; then b \
        is moved back, and f is deleted again.";
    for (third, name, more) in [
        (
            Third::Plain,
            "two deletes, and a third beside both",
            "Beside all that, f is deleted by one who knew of none of it. The two are one \
                delete by that third: every node has one number.",
        ),
        (
            Third::Beside,
            "two deletes, and one written beside, beside both",
            "Beside all that is a delete of f written beside. It makes nothing one: b has a \
                number of its own.",
        ),
        (
            Third::Nothing,
            "two deletes, and one that does nothing beside both",
            "Beside all that, f is deleted by one for whom it was deleted already, from a \
                delete and a restore before. That does nothing, and makes nothing one: b has a \
                number of its own.",
        ),
    ] {
        let t = twice(1, third);
        v.case(name, &format!("{what} {more}"), &t.l, &named(&t));
    }
    let mut l = Log::new(Profile::RELATIONSHIP, 1);
    let start = [l.space];
    let (e1, talk) = l.make(&start, create(1, ROOT, "", Record::new()));
    let (e2, said) = l.make(&[e1], create(2, talk, "", Record::new().with(1, "a")));
    let named = |kind, field| create(kind, talk, "", Record::new().with(field, id(said)));
    l.write(&[e2], vec![named(2, 3)]);
    l.write(&[e2], vec![named(4, 1)]);
    l.write(&[e2], vec![SpaceOp::delete(said)]);
    let nodes = vec![("conversation", talk), ("message", said)];
    v.case(
        "an answer and a read marker beside a delete of the message",
        "A message is deleted while one answers it (field 3) and another reads up to it (field \
            1 of the marker): neither touches it, and it is deleted.",
        &l,
        &nodes,
    );
    l.write(&[e2], vec![create(3, said, "", Record::new().with(1, "+"))]);
    v.case(
        "a reaction beside a delete of the message",
        "The same, and a reaction is made under the message: that touches it, so it stays, with \
            a delete conflict.",
        &l,
        &nodes,
    );
    v.check();
}
