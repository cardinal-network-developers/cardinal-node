//! What a delete and a restore do beside each other
//! (`state.md#deletion-yields-to-concurrent-work`), told from what each was
//! written knowing of, and never from which of two ids is smaller: every
//! history here is written with many salts, so that concurrent entries
//! fall in every order, and comes out the same.

mod log;

use cardinal_encoding::Record;
use cardinal_space::entry::derived_id;
use cardinal_space::{NodeId, Profile, SpaceOp, ROOT};
use log::vectors::Vectors;
use log::{create, Log};

const SALTS: u64 = 12;

/// (deleted, in a delete conflict)
const THERE: (bool, bool) = (false, false);
const GONE: (bool, bool) = (true, false);
const KEPT: (bool, bool) = (false, true);

/// Folder `f` with folder `g` with file `a`, and file `b` in `f`.
struct Tree {
    l: Log,
    last: [u8; 32],
    f: NodeId,
    g: NodeId,
    a: NodeId,
    b: NodeId,
}

fn tree(salt: u64) -> Tree {
    let mut l = Log::new(Profile::FILES, salt);
    let start = [l.space];
    let ops = vec![
        create(1, ROOT, "f", Record::new()),
        SpaceOp::create_under(cardinal_space::NodeKind::Uint(1), 0, "g", Record::new()),
        SpaceOp::create_under(cardinal_space::NodeKind::Uint(2), 1, "a", Record::new()),
        SpaceOp::create_under(cardinal_space::NodeKind::Uint(2), 0, "b", Record::new()),
    ];
    let last = l.write(&start, ops);
    let [f, g, a, b] = [0, 1, 2, 3].map(|i| derived_id(&last, i));
    Tree {
        l,
        last,
        f,
        g,
        a,
        b,
    }
}

impl Tree {
    fn delete(&mut self, on: &[[u8; 32]], n: NodeId) -> [u8; 32] {
        self.l.write(on, vec![SpaceOp::delete(n)])
    }

    fn beside(&mut self, on: &[[u8; 32]], n: NodeId) -> [u8; 32] {
        self.l.write(on, vec![SpaceOp::delete_beside(n)])
    }

    fn restore(&mut self, on: &[[u8; 32]], n: NodeId) -> [u8; 32] {
        self.l.write(on, vec![SpaceOp::restore(n)])
    }

    /// Of f, g, a and b.
    fn flags(&self) -> [(bool, bool); 4] {
        self.l
            .flags(&[self.f, self.g, self.a, self.b])
            .try_into()
            .unwrap()
    }
}

fn whatever_the_ids(history: impl Fn(&mut Tree) -> [(bool, bool); 4]) {
    for salt in 1..=SALTS {
        let mut t = tree(salt);
        let want = history(&mut t);
        assert_eq!(t.flags(), want, "salt {salt}");
    }
}

/// B1: deleted, then beside each other restored and deleted again. The
/// second delete deletes what was deleted: it does nothing.
#[test]
fn a_restore_loses_to_no_delete_of_what_was_deleted() {
    whatever_the_ids(|t| {
        let gone = t.delete(&[t.last], t.f);
        t.restore(&[gone], t.f);
        t.delete(&[gone], t.f);
        [THERE; 4]
    });
    // written beside, the same
    whatever_the_ids(|t| {
        let gone = t.delete(&[t.last], t.f);
        t.restore(&[gone], t.f);
        t.beside(&[gone], t.f);
        [THERE; 4]
    });
    // and what was made in it meanwhile stays
    for salt in 1..=SALTS {
        let mut t = tree(salt);
        let gone = t.delete(&[t.last], t.f);
        let (made, new) = t.l.make(&[gone], create(2, t.f, "new", Record::new()));
        t.restore(&[made], t.f);
        t.delete(&[made], t.f);
        assert_eq!(t.l.flags(&[t.f, t.a, new]), [THERE; 3]);
    }
}

/// A third device deleted the folder knowing of neither: its delete yields
/// to the restore, which brings back everything it brings back.
#[test]
fn a_restore_brings_back_the_whole_beside_a_delete_that_knew_of_nothing() {
    whatever_the_ids(|t| {
        let gone = t.delete(&[t.last], t.f);
        t.restore(&[gone], t.f);
        t.delete(&[t.last], t.f);
        [KEPT, THERE, THERE, THERE]
    });
    // so with a delete of the folder above the one restored: that folder
    // stays, for what is in it, and the rest goes
    whatever_the_ids(|t| {
        let gone = t.delete(&[t.last], t.g);
        t.restore(&[gone], t.g);
        t.delete(&[t.last], t.f);
        [KEPT, THERE, THERE, GONE]
    });
    whatever_the_ids(|t| {
        let gone = t.delete(&[t.last], t.g);
        t.restore(&[gone], t.g);
        t.delete(&[gone], t.f);
        [KEPT, THERE, THERE, GONE]
    });
    // written beside, it flags the node whichever comes first
    whatever_the_ids(|t| {
        let gone = t.delete(&[t.last], t.f);
        t.restore(&[gone], t.f);
        t.beside(&[t.last], t.f);
        [KEPT, THERE, THERE, THERE]
    });
}

/// What was deleted on its own before a folder was stays deleted when the
/// folder is restored, and two restores of one delete are one.
#[test]
fn a_restore_undoes_what_its_delete_took_and_no_more() {
    whatever_the_ids(|t| {
        let one = t.delete(&[t.last], t.a);
        let two = t.delete(&[one], t.f);
        t.restore(&[two], t.f);
        t.restore(&[two], t.f);
        [THERE, THERE, GONE, THERE]
    });
    // two restores beside each other, and a delete that knew of one: the
    // folder was back when it was written
    whatever_the_ids(|t| {
        let gone = t.delete(&[t.last], t.f);
        let back = t.restore(&[gone], t.f);
        t.restore(&[gone], t.f);
        t.delete(&[back], t.f);
        [KEPT, THERE, THERE, THERE]
    });
}

/// A successor starts from the canonical state alone, and a restore there
/// does what it would have done here.
#[test]
fn a_restore_does_the_same_in_a_successor() {
    for salt in 1..=SALTS {
        let mut t = tree(salt);
        let gone = t.delete(&[t.last], t.a);
        let gone = t.delete(&[gone], t.g);
        let gone = t.delete(&[gone], t.f);
        let before = t.l.state();
        let nodes = [t.f, t.g, t.a, t.b];
        for n in nodes {
            let mut next = Log::succeeding(Profile::FILES, salt, &before);
            let start = [next.space];
            next.write(&start, vec![SpaceOp::restore(n)]);
            let mut here = t.l.again();
            here.write(&[gone], vec![SpaceOp::restore(n)]);
            assert_eq!(next.flags(&nodes), here.flags(&nodes));
        }
    }
}

/// x is moved out of the deleted N, N is restored, x is moved back, and N is
/// restored again: the second restore finds N's flag cleared, and brings back
/// what the last delete of N took. Where the deletes came before a succession
/// it does what it does without one: a delete that is only a number is of the
/// topmost nodes that have the number.
#[test]
fn a_second_restore_does_the_same_in_a_successor() {
    type History = fn(&mut Tree) -> Vec<[u8; 32]>;
    // N is g, and x is a
    let cases: [(History, [(bool, bool); 4]); 4] = [
        // g deleted itself
        (|t| vec![t.delete(&[t.last], t.g)], [THERE; 4]),
        // g kept by a delete conflict
        (kept, [THERE; 4]),
        // g deleted with the folder around it: no delete of g
        (
            |t| vec![t.delete(&[t.last], t.f)],
            [GONE, THERE, GONE, GONE],
        ),
        // the same, and g already moved out of that folder
        (
            |t| {
                let gone = t.delete(&[t.last], t.g);
                let gone = t.delete(&[gone], t.f);
                vec![t.l.write(&[gone], vec![SpaceOp::mv(t.g, ROOT, "g")])]
            },
            [GONE, THERE, THERE, GONE],
        ),
    ];
    for salt in 1..=SALTS {
        for (i, (before, want)) in cases.iter().enumerate() {
            let mut t = tree(salt);
            let heads = before(&mut t);
            let mut next = Log::succeeding(Profile::FILES, salt, &t.l.state());
            let start = vec![next.space];
            let mut here = t.l.again();
            for (l, on) in [(&mut here, heads), (&mut next, start)] {
                restored_twice(l, on, &t);
                let got = l.flags(&[t.f, t.g, t.a, t.b]);
                assert_eq!(got, *want, "case {i}, salt {salt}");
            }
        }
    }
}

/// g is deleted, and beside that changed: it stays, and a goes.
fn kept(t: &mut Tree) -> Vec<[u8; 32]> {
    let set = SpaceOp::set(t.g, 1, Some("new".into()));
    vec![t.delete(&[t.last], t.g), t.l.write(&[t.last], vec![set])]
}

/// a is moved out of g, g restored, a moved back, and g restored again.
fn restored_twice(l: &mut Log, mut on: Vec<[u8; 32]>, t: &Tree) {
    for op in [
        SpaceOp::mv(t.a, ROOT, "a"),
        SpaceOp::restore(t.g),
        SpaceOp::mv(t.a, t.g, "a"),
        SpaceOp::restore(t.g),
    ] {
        on = vec![l.write(&on, vec![op])];
    }
}

/// A delete of what its writer had deleted already does nothing, also
/// where the first delete yielded in the merge, at the node or above it, to
/// work its writer had not seen.
#[test]
fn a_delete_of_what_its_writer_had_deleted_does_nothing() {
    // f is deleted, then a in it; beside both, f is restored
    whatever_the_ids(|t| {
        let one = t.delete(&[t.last], t.f);
        t.delete(&[one], t.a);
        t.restore(&[t.last], t.f);
        [KEPT, THERE, THERE, THERE]
    });
    // the same, a deleted by a delete written beside
    whatever_the_ids(|t| {
        let one = t.delete(&[t.last], t.f);
        t.beside(&[one], t.a);
        t.restore(&[t.last], t.f);
        [KEPT, THERE, THERE, THERE]
    });
    // the second delete names a folder: what it finds deleted beneath it
    // was deleted by the first, and stays as that left it
    whatever_the_ids(|t| {
        let one = t.delete(&[t.last], t.g);
        t.delete(&[one], t.f);
        t.restore(&[t.last], t.g);
        [KEPT, KEPT, THERE, GONE]
    });
    // f is deleted, then a; beside both, a is changed; someone who knows
    // the first delete and the change brings both back
    whatever_the_ids(|t| {
        let one = t.delete(&[t.last], t.f);
        t.delete(&[one], t.a);
        let (f, a) = (t.f, t.a);
        let new =
            t.l.write(&[t.last], vec![SpaceOp::set(a, 1, Some("new".into()))]);
        let both = vec![SpaceOp::restore(f), SpaceOp::restore(a)];
        t.l.write(&[one, new], both);
        [THERE; 4]
    });
    // and what one entry does means what the same ops in two would
    whatever_the_ids(|t| {
        let ops = vec![SpaceOp::delete(t.f), SpaceOp::delete(t.a)];
        t.l.write(&[t.last], ops);
        t.restore(&[t.last], t.f);
        [KEPT, THERE, THERE, THERE]
    });
}

/// Goes on with a log at random: deletes and restores above all, on heads
/// old and new.
fn at_random(l: &mut Log, mut entries: Vec<[u8; 32]>, nodes: &[NodeId], seed: u64) {
    let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    let mut below = |n: usize| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x >> 20) as usize % n
    };
    for _ in 0..6 + below(18) {
        let on = match below(3) {
            0 => l.dag.heads(),
            n => (0..n).map(|_| entries[below(entries.len())]).collect(),
        };
        let above = |x: &[u8; 32]| on.iter().any(|y| l.dag.is_ancestor(x, y));
        let mut on: Vec<_> = on.iter().filter(|x| !above(x)).copied().collect();
        on.sort();
        on.dedup();
        let mut ops = Vec::new();
        for _ in 0..1 + below(6) / 3 {
            let n = nodes[below(nodes.len())];
            ops.push(match below(12) {
                0..=4 => SpaceOp::delete(n),
                5 => SpaceOp::delete_beside(n),
                6..=8 => SpaceOp::restore(n),
                9 | 10 => {
                    let to = [ROOT, nodes[0], nodes[1], nodes[4]][below(4)];
                    SpaceOp::mv(n, to, "moved")
                }
                _ => SpaceOp::set(n, 1, Some("new".into())),
            });
        }
        entries.push(l.write(&on, ops));
    }
}

/// Histories made at random, each in a space and in one that starts from
/// what it came to: worked out by the definition, at once, and as they come,
/// they give one state. `ROUNDS` and `SEED` say how many and from which, and
/// `HISTORIES` a file to write them to as vectors, for another
/// implementation to work out.
#[test]
fn any_deletes_and_restores_are_what_the_definition_gives() {
    let env = |name, or| std::env::var(name).map_or(or, |n| n.parse::<u64>().unwrap());
    let first = env("SEED", 1);
    let file = std::env::var("HISTORIES").ok();
    let mut v = Vectors::new("histories", "Deletes and restores at random.");
    for seed in first..first + env("ROUNDS", 300) {
        let mut t = tree(seed);
        let other = create(1, ROOT, "h", Record::new());
        let (made, h) = t.l.make(&[t.last], other);
        let nodes = [t.f, t.g, t.a, t.b, h];
        at_random(&mut t.l, vec![made], &nodes, seed);
        // checks that each way gives the same
        let st = t.l.state();
        let mut next = Log::succeeding(Profile::FILES, seed, &st);
        let start = vec![next.space];
        at_random(&mut next, start, &nodes, !seed);
        next.state();
        if file.is_some() {
            v.case(&format!("{seed}"), "", &t.l, &Vec::new());
            v.case(&format!("{seed}, in a successor"), "", &next, &Vec::new());
        }
    }
    if let Some(file) = file {
        v.write_to(std::path::Path::new(&file));
    }
}

/// `vectors/state-deletes.json`.
#[test]
fn the_vectors_of_deletes_and_restores() {
    let named = |t: &Tree| vec![("f", t.f), ("g", t.g), ("a", t.a), ("b", t.b)];
    let mut v = Vectors::new(
        "state-deletes.json",
        "A delete and a restore beside each other (state.md#deletion-yields-to-concurrent-work, \
            D355). In each, folder f holds folder g and file b, and g holds file a.",
    );
    let pair = |salt, history: &dyn Fn(&mut Tree) -> [[u8; 32]; 2]| {
        let mut t = tree(salt);
        let two = history(&mut t);
        let named = named(&t);
        (t.l, named, two)
    };
    v.both(
        "a restore beside a second delete",
        "f is deleted; then one restores it and another, beside that, deletes it again. It was \
            deleted when that delete was written, so the delete does nothing: all is back, \
            with no conflict.",
        |salt| {
            pair(salt, &|t| {
                let gone = t.delete(&[t.last], t.f);
                [t.restore(&[gone], t.f), t.delete(&[gone], t.f)]
            })
        },
    );
    v.both(
        "a restore beside a second delete, and a file made in between",
        "The same, with a file made in f while it was deleted, which both had seen: it comes \
            back with f and stays.",
        |salt| {
            let mut t = tree(salt);
            let gone = t.delete(&[t.last], t.f);
            let (made, new) = t.l.make(&[gone], create(2, t.f, "new", Record::new()));
            let two = [t.restore(&[made], t.f), t.delete(&[made], t.f)];
            let named = [named(&t), vec![("new", new)]].concat();
            (t.l, named, two)
        },
    );
    v.both(
        "a restore beside a delete that knew of neither",
        "f is deleted and restored, and a third device deletes it having seen neither: that \
            delete yields, to all the restore brings back, and f says so.",
        |salt| {
            pair(salt, &|t| {
                let gone = t.delete(&[t.last], t.f);
                [t.restore(&[gone], t.f), t.delete(&[t.last], t.f)]
            })
        },
    );
    v.both(
        "a restore beside a delete of the folder above",
        "g is deleted, then one restores it and another, beside that, deletes f: f stays, for \
            g and a, and b goes.",
        |salt| {
            pair(salt, &|t| {
                let gone = t.delete(&[t.last], t.g);
                [t.restore(&[gone], t.g), t.delete(&[gone], t.f)]
            })
        },
    );
    v.both(
        "a second delete of what a restore kept",
        "One deletes f, and then a, which that had deleted; beside both, another restores f. \
            The first delete yields to the restore, and f says so. The second does nothing: a \
            was deleted when it was written, though here it never was.",
        |salt| {
            pair(salt, &|t| {
                let one = t.delete(&[t.last], t.f);
                let two = t.delete(&[one], t.a);
                [two, t.restore(&[t.last], t.f)]
            })
        },
    );
    v.both(
        "a second delete of what beneath was deleted already",
        "One deletes g, and then f; beside both, another restores g. The first delete yields, \
            and g says so. The second does nothing to g and a, deleted when it was written, and \
            f stays for them; b goes.",
        |salt| {
            pair(salt, &|t| {
                let one = t.delete(&[t.last], t.g);
                let two = t.delete(&[one], t.f);
                [two, t.restore(&[t.last], t.g)]
            })
        },
    );
    v.both(
        "a second delete of what concurrent work kept",
        "One deletes f, and then a. Beside both, another changes a. A third, who knows the \
            first delete and the change, restores f and a: all is there, with no conflict, for \
            the second delete does nothing.",
        |salt| {
            pair(salt, &|t| {
                let one = t.delete(&[t.last], t.f);
                let two = t.delete(&[one], t.a);
                let (f, a) = (t.f, t.a);
                let set = SpaceOp::set(a, 1, Some("new".into()));
                let new = t.l.write(&[t.last], vec![set]);
                let ops = vec![SpaceOp::restore(f), SpaceOp::restore(a)];
                [two, t.l.write(&[one, new], ops)]
            })
        },
    );
    let twice = |t: &mut Tree| {
        let (g, a) = (t.g, t.a);
        let new = |n| vec![SpaceOp::set(n, 1, Some("new".into()))];
        let on_a = t.l.write(&[t.last], new(a));
        let one = t.delete(&[t.last], t.f);
        let on_g = t.l.write(&[one, on_a], new(g));
        (one, on_a, on_g, t.delete(&[one, on_a], t.f))
    };
    let mut t = tree(1);
    let (_, _, on_g, two) = twice(&mut t);
    let mut then = t.l.again();
    v.case(
        "a node at which two deletes yielded, one after the other",
        "f is deleted, and beside that a is changed: f stays, and b goes. One who has seen \
            both deletes f again, and beside that g is changed: f stays again, and a goes. f \
            has the number of the later delete, which a has, and b that of the first.",
        &t.l,
        &named(&t),
    );
    then.write(&[on_g, two], vec![SpaceOp::restore(t.f)]);
    v.case(
        "a restore of a node at which two deletes yielded",
        "The same, and f is restored by one who has seen all: that is of the later delete, the \
            last in log order. a is back, and b stays deleted.",
        &then,
        &named(&t),
    );
    v.both(
        "two restores beside each other, one of which knows a later delete",
        "The same, restored by two beside each other: by one who has seen both deletes, and by \
            one who has seen the first alone. Each undoes the last delete it knows of, though \
            the other has cleared the flag of f already: all is back, whichever comes first.",
        |salt| {
            pair(salt, &|t| {
                let (one, on_a, on_g, two) = twice(t);
                let f = t.f;
                let all = t.l.write(&[on_g, two], vec![SpaceOp::restore(f)]);
                [all, t.restore(&[one, on_a], f)]
            })
        },
    );
    v.both(
        "a restore of a deleted node at which another delete yielded",
        "f is deleted by one who has seen a change of a, and beside that by one who has not: \
            the second yields to the change. f is deleted, and shows no conflict. One who \
            knows the first delete alone restores f: all is back, for the second yields to that \
            too, and now f shows the conflict the second left.",
        |salt| {
            pair(salt, &|t| {
                let a = t.a;
                let set = SpaceOp::set(a, 1, Some("new".into()));
                let new = t.l.write(&[t.last], vec![set]);
                let one = t.delete(&[new], t.f);
                let two = t.delete(&[t.last], t.f);
                [two, t.restore(&[one], t.f)]
            })
        },
    );
    // from here on in successors, whose restores have the canonical state
    // alone to go by
    let mut t = tree(1);
    t.delete(&[t.last], t.f);
    let a = t.a;
    t.l.write(&[t.last], vec![SpaceOp::set(a, 1, Some("new".into()))]);
    v.case(
        "a delete beside work on what is beneath",
        "f is deleted, and beside that a is changed: f and g stay, f with a delete conflict, \
            and b, which nobody touched, goes, with f's delete number.",
        &t.l,
        &named(&t),
    );
    let mut next = Log::succeeding(Profile::FILES, 1, &t.l.state());
    let start = [next.space];
    next.write(&start, vec![SpaceOp::restore(t.f)]);
    v.case(
        "a restore, in a successor, of what a delete conflict kept",
        "A space that starts from the state of the case before, where f is restored: the \
            conflict is over, and b is back, which had f's number.",
        &next,
        &named(&t),
    );
    let mut t = tree(1);
    let one = t.delete(&[t.last], t.a);
    t.delete(&[one], t.f);
    let mut next = Log::succeeding(Profile::FILES, 1, &t.l.state());
    let start = [next.space];
    next.write(&start, vec![SpaceOp::restore(t.f)]);
    v.case(
        "a restore, in a successor, of a folder with something deleted before it",
        "A space whose initial state has a deleted by one delete and f, g and b by another, \
            by their numbers: f restored brings g and b back, and not a.",
        &next,
        &named(&t),
    );
    let mut twice_in_a_successor = |name, what, before: &dyn Fn(&mut Tree)| {
        let mut t = tree(1);
        before(&mut t);
        let mut next = Log::succeeding(Profile::FILES, 1, &t.l.state());
        let start = vec![next.space];
        restored_twice(&mut next, start, &t);
        v.case(name, what, &next, &named(&t));
    };
    twice_in_a_successor(
        "a second restore, in a successor, of a folder deleted before it",
        "A space whose initial state has g deleted, and a by the same delete. a is moved out of \
            g, g is restored, a is moved back, and g is restored again. g has the delete's \
            number and nothing above it has, so the delete counts as one of g, the last there \
            was: a, which it took, is back.",
        &|t| {
            t.delete(&[t.last], t.g);
        },
    );
    twice_in_a_successor(
        "a second restore, in a successor, of what a delete conflict kept",
        "The same steps, where the initial state has g with a delete conflict and the number of \
            the delete that yielded there, which took a: a is back.",
        &|t| {
            kept(t);
        },
    );
    twice_in_a_successor(
        "a second restore, in a successor, of a folder deleted with the one around it",
        "The same steps, where the initial state has f, g, a and b deleted by one delete: it \
            counts as one of f, the topmost, and not of g. The second restore of g has no \
            delete of g to go by, and a stays deleted.",
        &|t| {
            t.delete(&[t.last], t.f);
        },
    );
    v.check();
}
