//! The sets of each case, and object sizes.

use cardinal_sync::{Id, MemSet};

/// An id: BLAKE3 of a tag and a number, uniformly random as real ids are.
pub fn id(tag: u8, n: u64) -> Id {
    let mut b = [0u8; 9];
    b[0] = tag;
    b[1..].copy_from_slice(&n.to_le_bytes());
    *blake3::hash(&b).as_bytes()
}

/// Entries of about 300 bytes to 2 KiB, uniformly.
pub fn size_small(id: &Id) -> usize {
    300 + (u16::from_le_bytes([id[30], id[31]]) as usize % 1749)
}

/// Objects of about 64 KB (60 to 68 KiB).
pub fn size_big(id: &Id) -> usize {
    60 * 1024 + (u16::from_le_bytes([id[30], id[31]]) as usize % 8192)
}

/// A case: what the receiver holds, and what each peer holds.
pub struct Case {
    /// Name.
    pub name: String,
    /// The receiver's set.
    pub receiver: MemSet,
    /// Each peer's set (all peers hold the same).
    pub peer: MemSet,
}

/// The base set size.
pub const BASE: u64 = 100_000;

/// The cases by name: `one-D` (the receiver lacks D of 100k), `split-D`
/// (each side lacks D/2 the other holds), `r1k` (the receiver holds 1k of
/// the peer's 100k, ten of them its own), `p1k` (the reverse), `new` (the
/// receiver holds nothing).
pub fn case(name: &str) -> Option<Case> {
    let base = |from: u64, to: u64| (from..to).map(|n| id(0, n));
    let (receiver, peer): (MemSet, MemSet) = if let Some(d) = name.strip_prefix("one-") {
        let d: u64 = d.parse().ok()?;
        (base(d, BASE).collect(), base(0, BASE).collect())
    } else if let Some(d) = name.strip_prefix("split-") {
        let d: u64 = d.parse().ok()?;
        let h = d / 2;
        (
            base(h, BASE).chain((0..d - h).map(|n| id(1, n))).collect(),
            base(0, BASE).collect(),
        )
    } else {
        match name {
            "r1k" => (
                base(0, 990).chain((0..10).map(|n| id(1, n))).collect(),
                base(0, BASE).collect(),
            ),
            "p1k" => (
                base(0, BASE).collect(),
                base(0, 990).chain((0..10).map(|n| id(2, n))).collect(),
            ),
            "new" => (MemSet::new(), base(0, BASE).collect()),
            _ => return None,
        }
    };
    Some(Case {
        name: name.to_string(),
        receiver,
        peer,
    })
}

/// The union's size.
pub fn union_len(c: &Case) -> usize {
    use cardinal_sync::SetStore;
    c.receiver.len() + c.peer.iter().filter(|i| !c.receiver.contains(i)).count()
}
