//! A space's log written by hand, for tests of the state tree: entries put
//! wherever a test wants them, and one state asked for, worked out in each
//! way there is.

#![allow(dead_code)]

pub mod vectors;

use std::collections::HashSet;

use cardinal_crypto::SigningKey;
use cardinal_encoding::{Record, Value};
use cardinal_identity::dag::Dag;
use cardinal_identity::EntryId;
use cardinal_space::entry::derived_id;
use cardinal_space::{NodeId, NodeKind, Profile, SpaceEntry, SpaceEntryBuilder, SpaceOp, State};

/// The space's owner, an admin and a writer.
pub const OWNER: [u8; 32] = [1; 32];
pub const ADMIN: [u8; 32] = [2; 32];
pub const WRITER: [u8; 32] = [3; 32];

pub struct Log {
    pub profile: Profile,
    pub dag: Dag<SpaceEntry>,
    pub space: EntryId,
    key: SigningKey,
    /// Mixed into every entry's time, so that the same history has other
    /// ids, and concurrent entries fall in another order.
    salt: u64,
    initial: Option<State>,
}

/// A `create` with fields.
pub fn create(kind: u64, parent: NodeId, name: &str, fields: Record) -> SpaceOp {
    SpaceOp::create(NodeKind::Uint(kind), parent, name, fields)
}

impl Log {
    pub fn new(profile: Profile, salt: u64) -> Log {
        Log::starting(profile, salt, None)
    }

    /// A space that starts from the canonical state of another.
    pub fn succeeding(profile: Profile, salt: u64, from: &State) -> Log {
        let initial = State::from_canonical(profile, &from.canonical()).unwrap();
        Log::starting(profile, salt, Some(initial))
    }

    fn starting(profile: Profile, salt: u64, initial: Option<State>) -> Log {
        let key = SigningKey::from_seed(&[9; 32]);
        let genesis = SpaceEntryBuilder::genesis(OWNER, [8; 32], [7; 16])
            .ops(vec![
                SpaceOp::start(profile),
                SpaceOp::add_member(OWNER, 3),
                SpaceOp::add_member(ADMIN, 2),
                SpaceOp::add_member(WRITER, 1),
            ])
            .time(salt)
            .sign(&key)
            .unwrap();
        let space = genesis.id();
        let mut dag = Dag::new();
        dag.insert(space, Vec::new(), genesis);
        Log {
            profile,
            dag,
            space,
            key,
            salt,
            initial,
        }
    }

    /// The same log, to go on from in another way.
    pub fn again(&self) -> Log {
        let mut dag = Dag::new();
        for x in self.dag.log_order() {
            let e = self.dag.get(x).unwrap().clone();
            dag.insert(*x, self.dag.parents(x).to_vec(), e);
        }
        Log {
            profile: self.profile,
            dag,
            space: self.space,
            key: SigningKey::from_seed(&[9; 32]),
            salt: self.salt,
            initial: self.initial.clone(),
        }
    }

    pub fn write_as(&mut self, who: [u8; 32], parents: &[EntryId], ops: Vec<SpaceOp>) -> EntryId {
        let e = SpaceEntryBuilder::new(self.space, parents, who, [8; 32], [7; 16])
            .ops(ops)
            .time(self.salt * 100_000 + self.dag.len() as u64)
            .sign(&self.key)
            .unwrap();
        let id = e.id();
        self.dag.insert(id, parents.to_vec(), e);
        id
    }

    /// Which entry it was to be written, by its time: the same whatever the
    /// salt.
    pub fn written(&self, x: &EntryId) -> u64 {
        self.dag.get(x).unwrap().time().unwrap() - self.salt * 100_000
    }

    /// An entry of the owner's.
    pub fn write(&mut self, parents: &[EntryId], ops: Vec<SpaceOp>) -> EntryId {
        self.write_as(OWNER, parents, ops)
    }

    /// An entry of the owner's that makes one node, and the node.
    pub fn make(&mut self, parents: &[EntryId], op: SpaceOp) -> (EntryId, NodeId) {
        let e = self.write(parents, vec![op]);
        (e, derived_id(&e, 0))
    }

    /// Its state, computed at once, by the definition, and as the entries
    /// come one by one in the order of `arrival` (every order that puts
    /// parents first gives the same): all alike, or the test fails.
    pub fn state(&self) -> State {
        let valid: HashSet<EntryId> = self.dag.log_order().iter().copied().collect();
        let counts =
            |dag: &Dag<SpaceEntry>, x: &EntryId| dag.get(x).is_some_and(|e| e.author() != WRITER);
        let initial = self.initial.as_ref();
        let whole = State::compute_from(self.profile, initial, &self.dag, &valid, &|x| {
            counts(&self.dag, x)
        });
        let slow = State::compute_by_definition(self.profile, initial, &self.dag, &valid);
        assert_eq!(slow.canonical(), whole.canonical(), "by the definition");
        // as they come: in log order, and with the entries that something
        // is concurrent with as late as they can be
        let order = self.dag.log_order().to_vec();
        for late in [false, true] {
            let mut left: Vec<EntryId> = order.clone();
            let mut dag: Dag<SpaceEntry> = Dag::new();
            let none = HashSet::new();
            let mut st = State::compute_from(self.profile, initial, &dag, &none, &|_| false);
            while !left.is_empty() {
                let ready = |x: &EntryId| self.dag.parents(x).iter().all(|p| dag.contains(p));
                let mut at = left.iter().enumerate().filter(|(_, x)| ready(x));
                let i = match late {
                    false => at.next(),
                    true => at.next_back(),
                };
                let x = left.remove(i.expect("one is ready").0);
                let e = self.dag.get(&x).unwrap();
                let last = dag.descends_from_all_heads(self.dag.parents(&x));
                dag.insert(x, self.dag.parents(&x).to_vec(), e.clone());
                let by = |y: &EntryId| counts(&dag, y);
                if last {
                    st.append(&dag, e, &by);
                } else if !st.insert(&dag, e, &by) {
                    let held: HashSet<EntryId> = dag.log_order().iter().copied().collect();
                    st = State::compute_from(self.profile, initial, &dag, &held, &by);
                }
            }
            assert_eq!(st.canonical(), whole.canonical(), "as they come: {late}");
        }
        whole
    }

    /// The canonical state without what turns on ids alone: for each node
    /// asked for, whether it is deleted and in a delete conflict.
    pub fn flags(&self, nodes: &[NodeId]) -> Vec<(bool, bool)> {
        let st = self.state();
        let of = |n: &NodeId| st.node(n).map(|n| (n.deleted, n.delete_conflict));
        nodes.iter().map(|n| of(n).expect("a node")).collect()
    }
}

/// A value holding a node's id.
pub fn id(n: NodeId) -> Value {
    Value::from(n.to_vec())
}
